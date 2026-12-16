"""Opt-in offline semantic index of public advisory identifiers and package metadata.

This is discovery only, not applicability, reachability or severity analysis.
Native CVE lookup and OSV package querying remain independent and unchanged.
"""
from hashlib import sha256
from itertools import chain, islice
import json
from pathlib import Path
import re
from types import MappingProxyType

from .contracts import KnowledgeRecord, KnowledgeSource
from .cve import CveDirectoryProvider, MAX_RECORD_BYTES
from .embedding_cache import SQLiteEmbeddingCache
from .semantic import EmbeddingProvider, SemanticReferenceSearch

_OSV_ID = re.compile(r"[A-Za-z0-9]+(?:[-_.][A-Za-z0-9]+)+")
_TOKEN = re.compile(r"[A-Za-z0-9@+._/-]{1,96}")
_LABEL = re.compile(r"[A-Za-z0-9@+._/-]+(?: [A-Za-z0-9@+._/-]+){0,5}")
_MAX_AFFECTED = 64
_MAX_TERMS = 8


class _AdvisoryIndex(SemanticReferenceSearch):
    _namespaces = MappingProxyType({"CVE": "cve", "OSV": "osv"})


def _metadata(entries, fields, *, nested=None):
    if not isinstance(entries, list):
        return ()
    terms = set()
    for entry in islice(entries, _MAX_AFFECTED):
        if nested and isinstance(entry, dict):
            entry = entry.get(nested)
        if not isinstance(entry, dict):
            continue
        for field in fields:
            value = entry.get(field)
            if not isinstance(value, str) or len(value) > 96 or value.casefold() in {"n/a", "unknown"}:
                continue
            pattern = _LABEL if field in {"vendor", "product"} else _TOKEN
            if pattern.fullmatch(value):
                terms.add(value)
    return tuple(sorted(terms, key=lambda value: (value.casefold(), value))[:_MAX_TERMS])


def _cve_projection(cve, identifier):
    native = cve.lookup(identifier)
    if native["status"] != "published":
        raise ValueError("expected a published CVE in the selected snapshot")
    source = native["source"]
    terms = _metadata(native["record"]["containers"]["cna"].get("affected"),
                      ("vendor", "product", "packageName"))
    return KnowledgeRecord(identifier=identifier, scope="public_reference", kind="cve",
                           title=" | ".join(terms) or None, category="vulnerability advisory",
                           source=KnowledgeSource(name=source["name"], uri=source["uri"],
                               revision=source["revision"], archive_sha256=source["sha256"]))


def _osv_projection(path):
    path = Path(path)
    if not path.is_file():
        raise ValueError("expected a local OSV JSON file")
    with path.open("rb") as stream:
        raw = stream.read(MAX_RECORD_BYTES + 1)
    if not raw or len(raw) > MAX_RECORD_BYTES:
        raise ValueError("invalid OSV record size")
    record = json.loads(raw)
    identifier = record.get("id") if isinstance(record, dict) else None
    if not isinstance(identifier, str) or len(identifier) > 96 or not _OSV_ID.fullmatch(identifier):
        raise ValueError("invalid OSV identifier")
    if record.get("withdrawn") is not None:
        raise ValueError("withdrawn OSV advisory")
    terms = _metadata(record.get("affected"), ("ecosystem", "name"), nested="package")
    return KnowledgeRecord(identifier=f"OSV-{identifier}", scope="public_reference", kind="osv",
                           title=" | ".join(terms) or None, category="package security advisory",
                           source=KnowledgeSource(name="OSV", uri=f"https://osv.dev/vulnerability/{identifier}",
                               archive_sha256=sha256(raw).hexdigest()))


class AdvisorySemanticSearch:
    """Search a bounded, operator-selected subset with an explicitly supplied encoder."""

    def __init__(self, index):
        self._index = index

    @classmethod
    def from_snapshots(cls, provider: EmbeddingProvider, *,
                       cve: CveDirectoryProvider | None = None, cve_ids=(), osv_files=(),
                       cache: SQLiteEmbeddingCache | None = None, max_records: int = 10_000):
        def cve_records():
            for identifier in cve_ids:
                if cve is None:
                    raise ValueError("CVE identifiers require a local CVE provider")
                yield _cve_projection(cve, identifier)

        records = chain(cve_records(), (_osv_projection(path) for path in osv_files))
        return cls(_AdvisoryIndex(records, provider, max_records=max_records, cache=cache))

    def search(self, query: str, *, source_id: str | None = None, limit: int = 20) -> dict:
        result = self._index.search(query, source_id=source_id, limit=limit)
        hits = []
        for hit in result["hits"]:
            record = hit["record"]
            namespace, _, remainder = record["identifier"].partition("-")
            original = record["identifier"] if namespace == "CVE" else remainder
            source = record["source"]
            hits.append({"score": hit["score"], "advisory": {
                "id": original, "source_id": record["kind"],
                "package_terms": record["title"].split(" | ") if record["title"] else [],
                "source": {"name": source["name"], "uri": source["uri"],
                           "revision": source["revision"], "sha256": source["archive_sha256"]},
            }})
        return {**result, "schema_version": "knowledge-advisory-semantic-search/v1", "hits": hits}
