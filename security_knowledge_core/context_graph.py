"""Bounded read-only composition of CVE observations and public reference edges."""
from collections import deque
from math import isfinite

from .contracts import ReferenceFound, ReferenceQuery
from .graph import GraphStore, canonical_id
from .observations import ObservationStore, check_id
from .profile import weakness_ids


def vulnerability_context(identifier: str, *, observations: ObservationStore, graph: GraphStore,
                          depth: int = 3, max_nodes: int = 100, max_edges: int = 200,
                          per_node: int = 50, include_native_metadata: bool = False) -> dict:
    """Use most recently *received* observations; never claim source freshness."""
    check_id(identifier)
    for value, lower, upper in ((depth, 1, 5), (max_nodes, 1, 500),
                                (max_edges, 1, 1000), (per_node, 1, 100)):
        if type(value) is not int or not lower <= value <= upper:
            raise ValueError("invalid traversal budget")
    selected, inputs = {}, {}
    for key in ("cve", "kev", "nvd"):
        rows = observations.history(identifier, key, limit=1)["observations"]
        if not rows:
            inputs[key] = {"status": "no_observation"}
            selected[key] = {"status": "source_unavailable"}
            continue
        row = rows[0]
        selected[key] = row["result"]
        inputs[key] = {"status": row["result"]["status"], "sequence": row["sequence"],
                       "received_at": row["received_at"], "sha256": row["sha256"],
                       "source": row["result"]["source"]}
    nodes = {identifier: {"identifier": identifier, "depth": 0, "kind": "cve_query"}}
    edges, seen = [], set()
    queue = deque()
    truncated = False

    def append_edge(edge, other, level, key):
        nonlocal truncated
        if key in seen:
            return
        if len(edges) >= max_edges or (other not in nodes and len(nodes) >= max_nodes):
            truncated = True
            return
        if other not in nodes:
            query = ReferenceQuery(identifier=canonical_id(other))
            result = graph.lookup(query)
            node = {"identifier": other, "depth": level, "status": result.status}
            if isinstance(result, ReferenceFound):
                node.update(kind=result.record.kind, title=result.record.title,
                            lifecycle_status=result.record.lifecycle_status,
                            source=result.record.source.model_dump(mode="json"))
            nodes[other] = node
            queue.append(other)
        edges.append(edge)
        seen.add(key)

    for cwe, source_id in weakness_ids(selected):
        observed = inputs[source_id]
        append_edge({"from": identifier, "to": cwe, "relation": "reported_weakness",
                     "source_id": source_id, "observation_sequence": observed["sequence"],
                     "observation_sha256": observed["sha256"], "source": observed["source"]},
                    cwe, 1, ("observation", source_id, cwe))
    while queue:
        current = queue.popleft()
        level = nodes[current]["depth"]
        if level >= depth:
            continue
        page = graph.neighbors(ReferenceQuery(identifier=current), limit=per_node)
        truncated |= page["truncated"]
        for edge in page["assertions"]:
            start, end = edge["from"], edge["to"]
            if current not in (start, end):
                raise ValueError("nonincident graph assertion")
            other = end if current == start else start
            canonical_id(other)
            append_edge(edge, other, level + 1,
                        ("reference", start, end, edge["relation"], edge["asserted_by"], edge["source_id"]))
    result = {"schema_version": "knowledge-vulnerability-context/v1", "identifier": identifier,
            "selection": "most_recently_received_per_source", "consistency": "independent_reads",
            "inputs": inputs, "depth_limit": depth, "truncated": truncated,
            "nodes": list(nodes.values()), "assertions": edges}
    if include_native_metadata:
        # Preserve independent native fields; never choose a composite score.
        metadata = {}
        cve = selected["cve"]
        if cve["status"] == "published":
            cna = cve["record"].get("containers", {}).get("cna", {})
            if isinstance(cna, dict) and isinstance(cna.get("title"), str):
                metadata["CVE title"] = cna["title"]
        kev = selected["kev"]
        if kev["status"] == "listed":
            for field in ("dateAdded", "dueDate"):
                if isinstance(kev["record"].get(field), str):
                    metadata["KEV " + field] = kev["record"][field]
        nvd = selected["nvd"]
        if nvd["status"] == "found":
            metrics = nvd["record"].get("metrics", {})
            scores = []
            if isinstance(metrics, dict):
                for kind, entries in sorted(metrics.items()):
                    if not kind.startswith("cvssMetric") or not isinstance(entries, list):
                        continue
                    for entry in entries:
                        if len(scores) >= 24:
                            break
                        if not isinstance(entry, dict) or not isinstance(entry.get("cvssData"), dict):
                            continue
                        value = entry["cvssData"]
                        score = value.get("baseScore")
                        if type(score) not in (int, float) or not isfinite(score) or not 0 <= score <= 10:
                            continue
                        vector = value.get("vectorString")
                        if not isinstance(vector, str):
                            continue
                        source = entry.get("source")
                        scores.append({"kind":kind, "source":source if isinstance(source,str) else None,
                                       "base_score":score,"vector":vector})
            if scores:
                metadata["NVD native CVSS"] = scores
        result["native_metadata"] = metadata
    return result
