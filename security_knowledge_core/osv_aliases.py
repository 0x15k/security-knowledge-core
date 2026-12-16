"""Resolve CVE aliases within an explicitly supplied public OSV record set."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re

from .kev import CVE_PATTERN

MAX_BYTES = 32 * 1024 * 1024
MAX_RECORDS = 10000
MAX_ALIASES = 256


def build_index(raw):
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_BYTES:
        raise ValueError("invalid OSV record set size")
    records = json.loads(raw)
    if not isinstance(records, list) or len(records) > MAX_RECORDS:
        raise ValueError("expected a bounded array of public OSV records")
    identities, index = {}, {}
    for record in records:
        if not isinstance(record, dict):
            raise ValueError("invalid OSV record")
        identifier = record.get("id")
        if not isinstance(identifier, str) or not identifier.strip() or len(identifier) > 128:
            raise ValueError("invalid OSV identity")
        aliases = record.get("aliases", [])
        if not isinstance(aliases, list) or len(aliases) > MAX_ALIASES or any(
            not isinstance(alias, str) or not alias.strip() or len(alias) > 128 for alias in aliases
        ):
            raise ValueError("invalid OSV aliases")
        if identifier in identities:
            if identities[identifier] != record:
                raise ValueError("conflicting OSV records")
            continue
        identities[identifier] = record
        for alias in {identifier, *aliases}:
            if re.fullmatch(CVE_PATTERN, alias):
                index.setdefault(alias, []).append(record)
    return index, len(identities)


class OsvAliasProvider:
    """Scoped local record set; missing aliases do not imply global absence."""

    def __init__(self, path):
        self._index, self._source = None, None
        try:
            with Path(path).open("rb") as stream:
                raw = stream.read(MAX_BYTES + 1)
            index, count = build_index(raw)
        except (OSError, ValueError, TypeError, RecursionError):
            return
        self._index = index
        self._source = {"name": "OSV record set", "scope": "operator_supplied_public_records",
                        "sha256": hashlib.sha256(raw).hexdigest(), "records": count}

    def lookup(self, identifier):
        if not isinstance(identifier, str) or not re.fullmatch(CVE_PATTERN, identifier):
            raise ValueError("expected CVE identifier")
        result = {"schema_version": "knowledge-osv-aliases/v1", "identifier": identifier,
                  "status": "source_unavailable", "source": deepcopy(self._source)}
        if self._index is not None:
            matches = sorted(self._index.get(identifier, []), key=lambda item: item["id"])
            result["status"] = "found" if matches else "not_in_snapshot"
            result["advisories"] = deepcopy(matches)
        return result
