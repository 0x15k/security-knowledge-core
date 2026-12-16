"""Bounded, optional local public-reference graph explorer."""
import argparse
from collections import defaultdict, deque
from pathlib import Path

from .contracts import ReferenceQuery
from .graph import SQLiteGraphReader
from .registry import NAMESPACES

MAX_NODES = 120
MAX_EDGES = 300
MAX_DEPTH = 6


class Explorer:
    def __init__(self, reader: SQLiteGraphReader):
        self.reader = reader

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
        return {"schema_version": "knowledge-explorer-graph/v1", "status": "ok",
                "center": center, "nodes": nodes, "edges": edges,
                "depth": depth, "family": family,
                "inventory": dict(sorted(inventory.items())),
                "truncated": truncated or omitted}


def main(argv=None):
    from .transport import build_read_service, make_http_server

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path, help="existing local graph database")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--model-dir", type=Path, help="opt-in to pre-provisioned local BGE model")
    parser.add_argument("--embedding-cache", type=Path, help="optional separate document-vector cache")
    args = parser.parse_args(argv)
    if args.embedding_cache and not args.model_dir:
        parser.error("--embedding-cache requires --model-dir")
    reader = SQLiteGraphReader(args.db)
    # Validate existing graph; never create or migrate it from the UI launcher.
    reader.read_public_corpus()
    provider = cache = None
    if args.model_dir:
        from .benchmark import LocalBgeEncoder
        from .embedding_cache import SQLiteEmbeddingCache
        provider = LocalBgeEncoder(args.model_dir)
        if args.embedding_cache:
            cache = SQLiteEmbeddingCache(args.embedding_cache)
    service = build_read_service(args.db, embedding_provider=provider, embedding_cache=cache)
    with make_http_server(service, port=args.port, explorer=Explorer(reader)) as server:
        print(f"Knowledge Explorer: http://127.0.0.1:{server.server_port}/", flush=True)
        server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
