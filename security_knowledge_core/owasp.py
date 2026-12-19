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
RELATIONS = {"maps_to_control", "evaluates", "has_test", "mitigated_by", "mitigates", "covered_by", "demonstrates", "has_demo", "references_best_practice"}


TEXT_FIELDS = ("title", "category", "platform", "statement", "url", "weakness", "status",
               "alias", "generation", "path", "test", "demo_kind")
LIST_FIELDS = ("platforms", "profiles", "types", "code")


def load_projection(path=None):
    """Return the validated public OWASP projection with its original provenance."""
    resource = files("security_knowledge_core").joinpath("data", "owasp_mas.json") if path is None else Path(path)
    with resource.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("OWASP projection exceeds size limit")
    graph = json.loads(raw)
    if graph.get("schema") not in {"owasp-mas-public/v1", "owasp-mas-public/v2"}:
        raise ValueError("invalid OWASP projection schema")
    official = graph["schema"] == "owasp-mas-public/v2"
    meta, nodes = graph["meta"], graph["nodes"]
    if official and ("source_graph" in meta or set(meta["sources"]) != {"masvs", "maswe", "mastg"}):
        raise ValueError("official OWASP snapshot has downstream provenance")
    if not nodes:
        raise ValueError("empty OWASP projection")
    for identifier, node in nodes.items():
        kind = node["kind"]
        if kind not in KINDS:
            raise ValueError("non-public OWASP node kind")
        standard = KINDS[kind]
        if not re.fullmatch(PATTERNS[kind], identifier) or node["source"] != "OWASP/" + standard:
            raise ValueError("invalid public OWASP node")
        upstream = meta["sources"][standard]
        if upstream["repo"] != "https://github.com/OWASP/" + standard or not upstream["ref"]:
            raise ValueError("invalid OWASP provenance")
        if official and (not re.fullmatch(r"[0-9a-f]{40}", upstream["ref"])
                         or not re.fullmatch(r"[0-9a-f]{64}", upstream["archive_sha256"])
                         or not node.get("url", "").startswith(upstream["repo"] + "/blob/" + upstream["ref"] + "/")):
            raise ValueError("invalid official OWASP source revision")
        for field in TEXT_FIELDS:
            if node.get(field) is not None and not isinstance(node[field], str):
                raise ValueError("invalid OWASP text field")
        for field in LIST_FIELDS:
            value = node.get(field, [])
            if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
                raise ValueError("invalid OWASP list field")
    for edge in graph["edges"]:
        if edge["from"] not in nodes or edge["to"] not in nodes or edge["rel"] not in RELATIONS:
            raise ValueError("non-public OWASP edge")
    return graph


def load_records(path=None):
    graph = load_projection(path)
    official = graph["schema"] == "owasp-mas-public/v2"
    meta, nodes = graph["meta"], graph["nodes"]
    records, adjacency = {}, {}
    for identifier, node in nodes.items():
        kind = node["kind"]
        upstream = meta["sources"][KINDS[kind]]
        cwes = tuple(sorted({
            "CWE-" + match.group(1)
            for value in node.get("cwe", [])
            if (match := re.fullmatch(r"(?:CWE-)?([1-9][0-9]*)", str(value)))
        }))
        records[identifier] = KnowledgeRecord(identifier=identifier, kind=kind, scope="public_reference",
            title=node.get("title"), category=node.get("category"), platform=node.get("platform"),
            platforms=node.get("platforms", ()), statement=node.get("statement"), uri=node.get("url"),
            weakness=node.get("weakness"), lifecycle_status=node.get("status"), cwe_ids=cwes,
            alias=node.get("alias"), profiles=node.get("profiles", ()), test_types=node.get("types", ()),
            generation=node.get("generation"),
            source=KnowledgeSource(name=node["source"], uri=upstream["repo"],
                                   revision=(upstream.get("version") or "commit") + "@" + upstream["ref"][:12] if official else upstream["ref"],
                                   snapshot_at=meta["generated_at"],
                                   archive_sha256=upstream["archive_sha256"] if official else None))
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
