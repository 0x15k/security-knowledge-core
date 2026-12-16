"""Explicit NVD enrichment with native records and independent source status."""
import hashlib
import json
import re
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .kev import CVE_PATTERN

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_BYTES = 8 * 1024 * 1024


def query_url(identifier):
    if not isinstance(identifier, str) or not re.fullmatch(CVE_PATTERN, identifier):
        raise ValueError("expected CVE identifier")
    return URL + "?" + urlencode({"cveIds": identifier})


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise HTTPError(req.full_url, code, "NVD redirects are not permitted", headers, fp)


def download(identifier):
    url = query_url(identifier)
    request = Request(url, headers={"Accept": "application/json", "User-Agent": "security-knowledge-core/0.1"})
    with build_opener(NoRedirect()).open(request, timeout=20) as response:
        if response.status != 200 or response.geturl() != url:
            raise ValueError("unexpected NVD response")
        return response.read(MAX_BYTES + 1)


def parse_response(raw, identifier):
    url = query_url(identifier)
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_BYTES:
        raise ValueError("invalid NVD response size")
    data = json.loads(raw)
    if not isinstance(data, dict) or data.get("format") != "NVD_CVE" or data.get("version") != "2.0":
        raise ValueError("invalid NVD response format")
    total, start, page = (data.get(k) for k in ("totalResults", "startIndex", "resultsPerPage"))
    records = data.get("vulnerabilities")
    if (any(type(v) is not int for v in (total, start, page)) or start != 0 or total not in (0, 1)
            or page < total or not isinstance(records, list) or len(records) != total):
        raise ValueError("incomplete or invalid NVD response")
    timestamp = data.get("timestamp")
    if not isinstance(timestamp, str) or not timestamp.strip():
        raise ValueError("missing NVD response timestamp")
    result = {"schema_version": "knowledge-nvd/v1", "identifier": identifier,
              "status": "not_found", "source": {"name": "NVD", "uri": url,
              "revision": data["version"], "snapshot_at": timestamp,
              "sha256": hashlib.sha256(raw).hexdigest()}}
    if total:
        wrapper = records[0]
        record = wrapper.get("cve") if isinstance(wrapper, dict) else None
        if not isinstance(record, dict) or record.get("id") != identifier:
            raise ValueError("NVD record identity mismatch")
        result.update(status="found", record=record)
    return result


def lookup(identifier, *, fetch=download):
    """Explicit online call. Transport and validation failures remain unavailable."""
    query_url(identifier)
    try:
        return parse_response(fetch(identifier), identifier)
    except (OSError, ValueError, TypeError, RecursionError):
        return {"schema_version": "knowledge-nvd/v1", "identifier": identifier,
                "status": "source_unavailable", "source": None}
