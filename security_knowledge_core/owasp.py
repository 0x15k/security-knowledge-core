"""Public-only projection of the OWASP MAS reference graph."""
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
# Optional upstream front-matter facts a node may carry, with their JSON shape.
TEXT_FIELDS = ("title", "category", "platform", "statement", "url", "weakness", "status",
               "alias", "generation", "path", "test", "demo_kind")
LIST_FIELDS = ("platforms", "profiles", "types", "code")


def _validate_node(identifier, node, meta):
    kind = node.get("kind")
    standard = KINDS.get(kind)
    if standard is None:
        raise ValueError("non-public OWASP node kind")
    if not re.fullmatch(PATTERNS[kind], identifier) or node["source"] != "OWASP/" + standard:
        raise ValueError("invalid public OWASP node")
    upstream = meta["sources"][standard]
    if upstream["repo"] != "https://github.com/OWASP/" + standard or not upstream["ref"]:
        raise ValueError("invalid OWASP provenance")
    for field in TEXT_FIELDS:
        if node.get(field) is not None and not isinstance(node[field], str):
            raise ValueError("invalid OWASP text field")
    for field in LIST_FIELDS:
        value = node.get(field, [])
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise ValueError("invalid OWASP list field")


def load_projection(path=None):
    """The validated public MAS graph: ``{"schema", "meta", "nodes", "edges"}``.

    Nodes keep the upstream front-matter shape (``url``, ``status``, ``cwe`` as
    numbers, ``profiles``, ``types``...). Every node and edge is public OWASP
    data; product nodes or relations are rejected, never served.
    """
    resource = files("security_knowledge_core").joinpath("data", "owasp_mas.json") if path is None else Path(path)
    with resource.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("OWASP projection exceeds size limit")
    graph = json.loads(raw)
    if graph.get("schema") != "owasp-mas-public/v1":
        raise ValueError("invalid OWASP projection schema")
    meta, nodes = graph["meta"], graph["nodes"]
    if not nodes:
        raise ValueError("empty OWASP projection")
    for identifier, node in nodes.items():
        _validate_node(identifier, node, meta)
    for edge in graph["edges"]:
        if edge["from"] not in nodes or edge["to"] not in nodes or edge["rel"] not in RELATIONS:
            raise ValueError("non-public OWASP edge")
    return graph


def load_records(path=None):
    graph = load_projection(path)
    meta, nodes = graph["meta"], graph["nodes"]
    records, adjacency = {}, {}
    for identifier, node in nodes.items():
        upstream = meta["sources"][KINDS[node["kind"]]]
        cwes = tuple(sorted({f"CWE-{number}" for number in node.get("cwe", [])
                             if re.fullmatch(r"[1-9][0-9]*", str(number))}))
        records[identifier] = KnowledgeRecord(identifier=identifier, kind=node["kind"], scope="public_reference",
            title=node.get("title"), category=node.get("category"), platform=node.get("platform"),
            platforms=node.get("platforms", ()), statement=node.get("statement"), uri=node.get("url"),
            weakness=node.get("weakness"), lifecycle_status=node.get("status"), cwe_ids=cwes,
            alias=node.get("alias"), profiles=node.get("profiles", ()), test_types=node.get("types", ()),
            generation=node.get("generation"),
            source=KnowledgeSource(name=node["source"], uri=upstream["repo"], revision=upstream["ref"],
                                   snapshot_at=meta["generated_at"]))
        adjacency[identifier] = set()
    for edge in graph["edges"]:
        start, end, relation = edge["from"], edge["to"], edge["rel"]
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
