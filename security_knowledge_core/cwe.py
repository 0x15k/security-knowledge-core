"""Independent offline provider for the existing public CWE snapshot format."""
import json
import re
from importlib.resources import files
from pathlib import Path

from .contracts import KnowledgeRecord, KnowledgeSource, ReferenceFound, ReferenceMiss, ReferenceQuery

MAX_SNAPSHOT_BYTES = 8 * 1024 * 1024


def validate_snapshot(data):
    if not isinstance(data, dict) or data.get("schema") not in {
        "cwe-name-snapshot/v1", "cwe-name-snapshot/v2",
    }:
        raise ValueError("invalid CWE snapshot schema")
    names, source = data.get("names"), data.get("source")
    if not isinstance(names, dict) or not names or not isinstance(source, dict):
        raise ValueError("invalid CWE snapshot structure")
    for key, value in names.items():
        if not re.fullmatch(r"[1-9][0-9]*", key) or not isinstance(value, str) or not value.strip():
            raise ValueError("invalid CWE name")
    if data["schema"] == "cwe-name-snapshot/v2":
        common_names = data.get("common_names")
        if not isinstance(common_names, dict):
            raise ValueError("invalid CWE common names")
        for key, value in common_names.items():
            if key not in names or not isinstance(value, str) or not value.strip():
                raise ValueError("invalid CWE common name")
    for key in ("uri", "revision", "snapshot_at", "sha256", "copyright", "terms"):
        if not isinstance(source.get(key), str) or not source[key].strip():
            raise ValueError("missing CWE snapshot provenance")
    if not re.fullmatch(r"[a-f0-9]{64}", source["sha256"]):
        raise ValueError("invalid archive digest")
    return data


def load_snapshot(path=None):
    resource = files("security_knowledge_core").joinpath("data", "cwe_names.json") if path is None else Path(path)
    with resource.open("rb") as stream:
        raw = stream.read(MAX_SNAPSHOT_BYTES + 1)
    if len(raw) > MAX_SNAPSHOT_BYTES:
        raise ValueError("CWE snapshot exceeds size limit")
    return validate_snapshot(json.loads(raw))


class CweSnapshotProvider:
    """An immutable in-memory snapshot; construct a new provider after refresh."""

    def __init__(self, path=None):
        try:
            data = load_snapshot(path)
            self._names = data["names"]
            provenance = data["source"]
            self._source = KnowledgeSource(
                name="MITRE CWE", uri=provenance["uri"], revision=provenance["revision"],
                snapshot_at=provenance["snapshot_at"], archive_sha256=provenance["sha256"],
            )
        except (OSError, ValueError, TypeError, RecursionError):
            self._names = None
            self._source = None

    def lookup(self, query: ReferenceQuery):
        identifier = query.identifier
        if not re.fullmatch(r"CWE-[1-9][0-9]*", identifier):
            return ReferenceMiss(identifier=identifier, status="source_unavailable")
        if self._names is None:
            return ReferenceMiss(identifier=identifier, status="source_unavailable")
        title = self._names.get(identifier[4:])
        if title is None:
            return ReferenceMiss(identifier=identifier, status="not_found")
        return ReferenceFound(record=KnowledgeRecord(
            identifier=identifier, scope="public_reference", kind="weakness", title=title,
            uri=f"https://cwe.mitre.org/data/definitions/{identifier[4:]}.html",
            source=self._source,
        ))
