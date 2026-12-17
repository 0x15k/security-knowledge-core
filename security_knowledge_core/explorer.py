"""Bounded, optional local public-reference graph explorer."""
import argparse
from collections import defaultdict, deque
from pathlib import Path
import re

from .context_graph import vulnerability_context
from .observations import SQLiteObservationReader, check_id

from .contracts import ReferenceQuery
from .graph import SQLiteGraphReader
from .registry import NAMESPACES

MAX_NODES = 120
MAX_EDGES = 300
MAX_DEPTH = 6


class Explorer:
    def __init__(self, reader: SQLiteGraphReader, observations=None):
        self.reader = reader
        self.observations = observations

    def graph(self, *, center=None, limit=80, depth=None, family=None):
        if type(limit) is not int or not 1 <= limit <= MAX_NODES:
            raise ValueError("invalid graph node limit")
        if depth is not None and (type(depth) is not int or not 0 <= depth <= MAX_DEPTH):
            raise ValueError("invalid graph depth")
        if family is not None and family not in NAMESPACES:
            raise ValueError("invalid reference family")
        if center is not None and family is not None:
            raise ValueError("family overview and centered view are mutually exclusive")
        if center is None and depth is not None:
            raise ValueError("depth requires a center")
        center = ReferenceQuery(identifier=center).identifier if center is not None else None
        # One coherent read; no remote fetch, mutation or inferred edges.
        records = {r.identifier: r for r in self.reader.read_public_corpus()}
        if center is not None and center not in records:
            return {"schema_version": "knowledge-explorer-graph/v1", "status": "not_found",
                    "center": center, "nodes": [], "edges": [], "truncated": False}
        inventory = defaultdict(int)
        for key in records:
            inventory[key.split("-", 1)[0]] += 1
        adjacent = defaultdict(set)
        edge_map = defaultdict(list)
        for record in records.values():
            for link in record.relationships:
                a, b = link.source_id, link.target_id
                if a not in records or b not in records or record.identifier not in (a, b):
                    continue
                adjacent[a].add(b)
                adjacent[b].add(a)
                edge_map[(a, b, link.relation)].append(record)
        ranked = sorted(records, key=lambda key: (-len(adjacent[key]), key))
        chosen = []
        seen = set()
        if center:
            queue = deque([(center, 0)])
            depth_limited = False
            seen.add(center)
            while queue and len(chosen) < limit:
                key, level = queue.popleft()
                chosen.append(key)
                if depth is not None and level >= depth:
                    depth_limited |= any(other not in seen for other in adjacent[key])
                    continue
                for other in sorted(adjacent[key], key=lambda k: (-len(adjacent[k]), k)):
                    if other not in seen:
                        seen.add(other)
                        queue.append((other, level + 1))
            truncated = bool(queue) or depth_limited
        else:
            # Balanced deterministic sampling across actual configured reference
            # families; within each family choose higher-degree records first.
            # This prevents a dense catalog from starving sparse families.
            buckets = defaultdict(deque)
            for key in ranked:
                prefix = key.split("-", 1)[0]
                if family is None or prefix == family:
                    buckets[prefix].append(key)
            total = sum(map(len, buckets.values()))
            while len(chosen) < limit and any(buckets.values()):
                for prefix in sorted(buckets):
                    if buckets[prefix] and len(chosen) < limit:
                        chosen.append(buckets[prefix].popleft())
            truncated = total > limit
        included = set(chosen)
        nodes = []
        for key in chosen:
            r = records[key]
            nodes.append({"id": key, "title": r.title, "kind": r.kind,
                          "source_id": NAMESPACES.get(key.split("-", 1)[0]),
                          "degree": len(adjacent[key])})
        edges = []
        omitted = False
        for (a, b, relation), assertions in sorted(edge_map.items()):
            if a not in included or b not in included:
                continue
            for record in sorted(assertions, key=lambda r: r.identifier):
                if len(edges) == MAX_EDGES:
                    omitted = True
                    break
                edges.append({"from": a, "to": b, "relation": relation,
                              "asserted_by": record.identifier,
                              "source": record.source.model_dump(mode="json")})
            if omitted:
                break
        result = {"schema_version": "knowledge-explorer-graph/v1", "status": "ok",
                  "center": center, "nodes": nodes, "edges": edges,
                  "depth": depth, "family": family,
                  "inventory": dict(sorted(inventory.items())),
                  "truncated": truncated or omitted}
        if center is None and family is None:
            # Whole-catalog overview: counts, not synthetic reference edges.
            internal, cross, degree = defaultdict(int), defaultdict(int), defaultdict(int)
            for (a, b, _), assertions in edge_map.items():
                left, right = a.split("-",1)[0], b.split("-",1)[0]
                count = len(assertions)
                if left == right:
                    internal[left] += count
                else:
                    cross[(left,right)] += count
                    degree[left] += count
                    degree[right] += count
            result["catalog_summary"] = {
                "nodes":[{"id":key,"kind":"cluster","count":count,
                          "degree":degree[key],"internal":internal[key]} for key,count in sorted(inventory.items())],
                "edges":[{"from":a,"to":b,"count":count} for (a,b),count in sorted(cross.items())],
            }
        return result

    def advisory_context(self, identifier, *, depth=2, limit=80):
        """Compose the native CVE context without altering the reference graph."""
        check_id(identifier)
        if self.observations is None:
            raise ValueError("observations not configured")
        if type(depth) is not int or not 1 <= depth <= 5:
            raise ValueError("invalid advisory depth")
        if type(limit) is not int or not 1 <= limit <= MAX_NODES:
            raise ValueError("invalid graph node limit")
        context = vulnerability_context(identifier, observations=self.observations,
            graph=self.reader, depth=depth, max_nodes=limit, max_edges=MAX_EDGES, include_native_metadata=True)
        inputs = dict(context["inputs"])
        nodes = []
        for n in context["nodes"]:
            key = n["identifier"]
            nodes.append({"id":key, "kind":n.get("kind","unresolved"), "title":n.get("title"),
                          "source_id":NAMESPACES.get(key.split("-",1)[0]),
                          "degree":0, "status":n.get("status","query")})
        edges = [dict(e, asserted_by=e.get("asserted_by", identifier)) for e in context["assertions"]]
        truncated = context["truncated"]
        # Additional stores remain distinct native observations. OSV edges
        # represent ONLY a documented alias from a found native result.
        native = dict(context.get("native_metadata", {}))
        for source_id in ("epss", "osv"):
            rows = self.observations.history(identifier, source_id, limit=1)["observations"]
            if not rows:
                inputs[source_id] = {"status":"no_observation"}
                continue
            row = rows[0]
            result = row["result"]
            info = {"status":result["status"], "sequence":row["sequence"],
                    "received_at":row["received_at"], "sha256":row["sha256"],
                    "source":result["source"]}
            inputs[source_id] = info
            if source_id == "epss" and result["status"] == "found":
                native["EPSS score"] = result["record"]["epss"]
                native["EPSS percentile"] = result["record"]["percentile"]
                native["EPSS score date"] = result["record"]["date"]
            if source_id == "osv" and result["status"] == "found":
                for record in result["advisories"]:
                    aid = record["id"]
                    if aid == identifier:
                        continue
                    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}", aid):
                        truncated = True
                        continue
                    if len(nodes) >= limit or len(edges) >= MAX_EDGES:
                        truncated = True
                        break
                    # Validated observations already require an explicit alias.
                    key = "OSV:" + aid
                    nodes.append({"id":key, "native_id":aid, "family":"OSV", "kind":"osv_advisory",
                                  "title":record.get("summary") if isinstance(record.get("summary"),str) else aid,
                                  "source_id":"osv", "status":"withdrawn" if record.get("withdrawn") else "found",
                                  "degree":0, "native_details":{"Observation SHA-256":row["sha256"],
                                  "Received at":row["received_at"]}})
                    edges.append({"from":identifier,"to":key,"relation":"documented_alias",
                                  "asserted_by":aid,"source_id":"osv","source":result["source"],
                                  "observation_sequence":row["sequence"],"observation_sha256":row["sha256"]})
        native.update({source.upper()+" status":value["status"] for source,value in inputs.items()})
        native["Consistency"] = context["consistency"]
        native["Selection"] = context["selection"]
        nodes[0].update(family="CVE",source_id="cve",title=native.get("CVE title",identifier),native_details=native,inputs=inputs)
        connected = defaultdict(set)
        for e in edges:
            connected[e["from"]].add(e["to"])
            connected[e["to"]].add(e["from"])
        for n in nodes:
            n["degree"] = len(connected[n["id"]])
        return {"schema_version":"knowledge-explorer-advisory/v1","status":"ok","center":identifier,
                "depth":depth,"nodes":nodes,"edges":edges,"truncated":truncated,
                "consistency":context["consistency"],"selection":context["selection"]}


def main(argv=None):
    from .transport import build_read_service, make_http_server

    parser = argparse.ArgumentParser(description=__doc__)
    database = parser.add_mutually_exclusive_group(required=True)
    database.add_argument("--db", type=Path, help="existing local graph database")
    database.add_argument("--sync-root", type=Path, help="adopt verified generations from this sync root")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--observations-db", type=Path, help="optional existing public CVE observation store")
    parser.add_argument("--model-dir", type=Path, help="opt-in to pre-provisioned local BGE model")
    parser.add_argument("--embedding-cache", type=Path, help="optional separate document-vector cache")
    args = parser.parse_args(argv)
    if args.embedding_cache and not args.model_dir:
        parser.error("--embedding-cache requires --model-dir")
    provider = cache = None
    if args.model_dir:
        from .benchmark import LocalBgeEncoder
        from .embedding_cache import SQLiteEmbeddingCache
        provider = LocalBgeEncoder(args.model_dir)
        if args.embedding_cache:
            cache = SQLiteEmbeddingCache(args.embedding_cache)
    observations = SQLiteObservationReader(args.observations_db) if args.observations_db else None
    if args.sync_root:
        from .generation_reader import GenerationReader
        generation_reader = GenerationReader(args.sync_root, embedding_provider=provider,
                                             embedding_cache=cache, observations=observations)
        service, explorer = generation_reader.snapshot()
    else:
        generation_reader = None
        reader = SQLiteGraphReader(args.db)
        reader.read_public_corpus()
        service = build_read_service(args.db, embedding_provider=provider, embedding_cache=cache)
        explorer = Explorer(reader, observations)
    with make_http_server(service, port=args.port, explorer=explorer,
                          generation_reader=generation_reader) as server:
        print(f"Knowledge Explorer: http://127.0.0.1:{server.server_port}/", flush=True)
        server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
