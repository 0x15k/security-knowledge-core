"""Public-only projection of the existing OWASP MAS reference graph."""
import json
from importlib.resources import files
from pathlib import Path
import re

from .contracts import KnowledgeRecord, KnowledgeRelation, KnowledgeSource, ReferenceFound, ReferenceMiss

MAX_BYTES = 8 * 1024 * 1024
KINDS = {"masvs_control": "masvs", "maswe": "maswe", "test": "mastg", "best": "mastg", "demo": "mastg"}
PATTERNS = {"masvs_control": r"MASVS-[A-Z]+-[0-9]+", "maswe": r"MASWE-[0-9]+",
            "test": r"MASTG-TEST-[0-9]+", "best": r"MASTG-BEST-[0-9]+", "demo": r"MASTG-DEMO-[0-9]+"}
RELATIONS = {"maps_to_control", "evaluates", "has_test", "mitigated_by", "mitigates", "covered_by", "demonstrates", "has_demo"}


def load_records(path=None):
    resource = files("security_knowledge_core").joinpath("data", "owasp_mas.json") if path is None else Path(path)
    with resource.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("OWASP projection exceeds size limit")
    graph = json.loads(raw)
    if graph.get("schema") != "owasp-mas-public/v1":
        raise ValueError("invalid OWASP projection schema")
    meta, nodes = graph["meta"], graph["nodes"]
    records, adjacency = {}, {}
    for identifier, node in nodes.items():
        kind = node["kind"]
        standard = KINDS[kind]
        if not re.fullmatch(PATTERNS[kind], identifier) or node["source"] != "OWASP/" + standard:
            raise ValueError("invalid public OWASP node")
        upstream = meta["sources"][standard]
        if upstream["repo"] != "https://github.com/OWASP/" + standard or not upstream["ref"]:
            raise ValueError("invalid OWASP provenance")
        cwes = tuple(sorted({f"CWE-{number}" for number in node.get("cwe", [])
                             if re.fullmatch(r"[1-9][0-9]*", str(number))}))
        records[identifier] = KnowledgeRecord(identifier=identifier, kind=kind, scope="public_reference",
            title=node.get("title"), category=node.get("category"), platform=node.get("platform"),
            platforms=node.get("platforms", ()), statement=node.get("statement"), uri=node.get("url"),
            weakness=node.get("weakness"), lifecycle_status=node.get("status"), cwe_ids=cwes,
            source=KnowledgeSource(name=node["source"], uri=upstream["repo"], revision=upstream["ref"],
                                   snapshot_at=meta["generated_at"]))
        adjacency[identifier] = set()
    if not records:
        raise ValueError("empty OWASP projection")
    for edge in graph["edges"]:
        start, end, relation = edge["from"], edge["to"], edge["rel"]
        if start not in records or end not in records or relation not in RELATIONS:
            raise ValueError("non-public OWASP edge")
        for identifier in {start, end}:
            adjacency[identifier].add((start, end, relation))
    return {identifier: record.model_copy(update={"relationships": tuple(
        KnowledgeRelation(source_id=start, target_id=end, relation=relation)
        for start, end, relation in sorted(adjacency[identifier]))}) for identifier, record in records.items()}


class OwaspProvider:
    def __init__(self, path=None):
        self._records = None
        try:
            self._records = load_records(path)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            pass

    def lookup(self, query):
        identifier = query.identifier
        if self._records is None or not any(re.fullmatch(pattern, identifier) for pattern in PATTERNS.values()):
            return ReferenceMiss(identifier=identifier, status="source_unavailable")
        record = self._records.get(identifier)
        return ReferenceFound(record=record) if record else ReferenceMiss(identifier=identifier, status="not_found")
