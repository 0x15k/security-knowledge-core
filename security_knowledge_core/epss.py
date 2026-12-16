"""Explicit FIRST EPSS lookup; preserve probability, percentile and score date."""
import hashlib
import json
import re
from datetime import date
from decimal import Decimal, InvalidOperation
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .kev import CVE_PATTERN

URL = "https://api.first.org/data/v1/epss"
MAX_BYTES = 256 * 1024


def score_date(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        raise ValueError("expected EPSS score date in YYYY-MM-DD format")
    return date.fromisoformat(value)


def query_url(identifier, on_date=None):
    if not isinstance(identifier, str) or not re.fullmatch(CVE_PATTERN, identifier):
        raise ValueError("expected CVE identifier")
    parameters = {"cve": identifier}
    if on_date is not None:
        score_date(on_date)
        parameters["date"] = on_date
    return URL + "?" + urlencode(parameters)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise HTTPError(req.full_url, code, "EPSS redirects are not permitted", headers, fp)


def download(identifier, on_date=None):
    url = query_url(identifier, on_date)
    request = Request(url, headers={"Accept": "application/json", "User-Agent": "security-knowledge-core/0.1"})
    with build_opener(NoRedirect()).open(request, timeout=20) as response:
        if response.status != 200 or response.geturl() != url:
            raise ValueError("unexpected EPSS response")
        return response.read(MAX_BYTES + 1)


def validate_score(value):
    if not isinstance(value, str) or not re.fullmatch(r"[01](?:\.[0-9]{1,18})?", value):
        raise ValueError("invalid EPSS score representation")
    try:
        if not Decimal(0) <= Decimal(value) <= Decimal(1):
            raise ValueError("EPSS score outside [0, 1]")
    except InvalidOperation as exc:
        raise ValueError("invalid EPSS score") from exc


def parse_response(raw, identifier, on_date=None):
    url = query_url(identifier, on_date)
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_BYTES:
        raise ValueError("invalid EPSS response size")
    data = json.loads(raw)
    if (not isinstance(data, dict) or data.get("status") != "OK"
            or data.get("status-code") != 200 or data.get("version") != "1.0"):
        raise ValueError("invalid EPSS response envelope")
    total, offset, limit = (data.get(key) for key in ("total", "offset", "limit"))
    records = data.get("data")
    if (any(type(value) is not int for value in (total, offset, limit)) or offset != 0
            or total not in (0, 1) or limit < total or not isinstance(records, list) or len(records) != total):
        raise ValueError("incomplete EPSS response")
    result = {"schema_version": "knowledge-epss/v1", "identifier": identifier,
              "status": "not_scored", "source": {"name": "FIRST EPSS", "uri": url,
              "api_version": data["version"], "sha256": hashlib.sha256(raw).hexdigest()}}
    if total:
        record = records[0]
        if not isinstance(record, dict) or record.get("cve") != identifier:
            raise ValueError("EPSS identity mismatch")
        validate_score(record.get("epss"))
        validate_score(record.get("percentile"))
        score_date(record.get("date"))
        if on_date is not None and record["date"] != on_date:
            raise ValueError("EPSS score date mismatch")
        result.update(status="found", record=record)
        result["source"]["score_date"] = record["date"]
    return result


def lookup(identifier, *, on_date=None, fetch=download):
    """Explicit online lookup, with unavailable distinct from not scored."""
    query_url(identifier, on_date)
    try:
        return parse_response(fetch(identifier, on_date), identifier, on_date)
    except (OSError, ValueError, TypeError, RecursionError):
        return {"schema_version": "knowledge-epss/v1", "identifier": identifier,
                "status": "source_unavailable", "source": None}
