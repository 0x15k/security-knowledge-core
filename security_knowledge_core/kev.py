"""CISA KEV catalog refresh and offline membership lookup."""
import hashlib
import json
import re
from datetime import datetime, date
from pathlib import Path
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError

from .snapshot_io import _publication_lock, publish_locked

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MAX_BYTES = 16 * 1024 * 1024
CVE_PATTERN = r"CVE-[0-9]{4}-[0-9]{4,19}"


def release_time(value):
    if not isinstance(value, str):
        raise ValueError("invalid KEV release time")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("KEV release time requires timezone")
    return parsed


def parse_catalog(raw):
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_BYTES:
        raise ValueError("invalid KEV catalog size")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("invalid KEV catalog")
    if not isinstance(data.get("catalogVersion"), str) or not data["catalogVersion"].strip():
        raise ValueError("invalid KEV version")
    release_time(data.get("dateReleased"))
    records, count = data.get("vulnerabilities"), data.get("count")
    if not isinstance(records, list) or type(count) is not int or count < 1 or len(records) != count:
        raise ValueError("invalid KEV count")
    seen = set()
    for record in records:
        if not isinstance(record, dict):
            raise ValueError("invalid KEV record")
        identifier = record.get("cveID")
        if not isinstance(identifier, str) or not re.fullmatch(CVE_PATTERN, identifier) or identifier in seen:
            raise ValueError("invalid or duplicate KEV identifier")
        seen.add(identifier)
        for key in ("vendorProject", "product", "vulnerabilityName", "shortDescription", "requiredAction"):
            if not isinstance(record.get(key), str) or not record[key].strip():
                raise ValueError("invalid KEV record field")
        for key in ("dateAdded", "dueDate"):
            value = record.get(key)
            if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
                raise ValueError("invalid KEV date")
            date.fromisoformat(value)
    return data


def read_valid(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    parse_catalog(raw)
    return raw


def provenance(raw, data):
    return {"name": "CISA KEV", "uri": URL, "revision": data["catalogVersion"],
            "snapshot_at": data["dateReleased"], "sha256": hashlib.sha256(raw).hexdigest()}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise HTTPError(req.full_url, code, "KEV redirects are not permitted", headers, fp)


def download():
    request = Request(URL, headers={"Accept": "application/json", "User-Agent": "security-knowledge-core/0.1"})
    with build_opener(NoRedirect()).open(request, timeout=20) as response:
        if response.status != 200 or response.geturl() != URL:
            raise ValueError("unexpected KEV download response")
        return response.read(MAX_BYTES + 1)


def refresh_kev(output: Path, *, fetch=download):
    raw = fetch()
    data = parse_catalog(raw)
    incoming = release_time(data["dateReleased"])
    with _publication_lock(output):
        active = None
        for path in (output, output.with_suffix(output.suffix + ".previous")):
            try:
                old_raw = read_valid(path)
                old = parse_catalog(old_raw)
            except (FileNotFoundError, ValueError, TypeError, RecursionError):
                continue
            existing = release_time(old["dateReleased"])
            if incoming < existing:
                raise ValueError("refusing KEV downgrade")
            if incoming == existing and old != data:
                raise ValueError("conflicting KEV release")
            if path == output and old == data:
                active = old_raw
        if active is None:
            changed = publish_locked(raw, output, read_valid)
        else:
            raw, changed = active, False
    return {"schema_version": "knowledge-refresh/v1", "status": "updated" if changed else "unchanged",
            "source": provenance(raw, data), "entries": data["count"]}


class KevProvider:
    def __init__(self, path):
        self._records = None
        self._source = None
        try:
            raw = read_valid(Path(path))
            data = parse_catalog(raw)
        except (OSError, ValueError, TypeError, RecursionError):
            return
        self._records = {record["cveID"]: record for record in data["vulnerabilities"]}
        self._source = provenance(raw, data)

    def lookup(self, identifier):
        from copy import deepcopy

        if not isinstance(identifier, str) or not re.fullmatch(CVE_PATTERN, identifier):
            raise ValueError("expected CVE identifier")
        result = {"schema_version": "knowledge-kev/v1", "identifier": identifier,
                  "status": "source_unavailable", "source": deepcopy(self._source)}
        if self._records is not None:
            record = self._records.get(identifier)
            result["status"] = "listed" if record is not None else "not_listed"
            if record is not None:
                result["record"] = deepcopy(record)
        return result
