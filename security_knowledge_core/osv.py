"""Explicit online OSV queries; never turn incomplete results into clean results."""
import hashlib
import json
from urllib.request import Request, build_opener
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler

URL = "https://api.osv.dev/v1/query"
MAX_PAGE_BYTES = 8 * 1024 * 1024
MAX_PAGES = 8
MAX_RECORDS = 10000


class AdvisoryUnavailable(RuntimeError):
    """A complete advisory query could not be established."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise HTTPError(req.full_url, code, "OSV redirects are not permitted", headers, fp)


def fetch_page(payload):
    request = Request(URL, data=json.dumps(payload).encode(), method="POST",
                      headers={"Content-Type": "application/json", "Accept": "application/json"})
    with build_opener(_NoRedirect()).open(request, timeout=10) as response:
        if response.status != 200 or response.geturl() != URL:
            raise AdvisoryUnavailable("unexpected OSV response")
        return response.read(MAX_PAGE_BYTES + 1)


def query_package(package_name, version, ecosystem, *, fetch=fetch_page):
    """Send only explicitly supplied package coordinates; return original OSV records."""
    for value in (package_name, version, ecosystem):
        if not isinstance(value, str) or not value.strip() or len(value) > 512:
            raise ValueError("nonempty package coordinates are required")
    payload = {"package": {"name": package_name, "ecosystem": ecosystem}, "version": version}
    records, digests, tokens = {}, [], set()
    try:
        for _ in range(MAX_PAGES):
            raw = fetch(dict(payload))
            if not isinstance(raw, bytes) or len(raw) > MAX_PAGE_BYTES:
                raise AdvisoryUnavailable("invalid OSV response size")
            page = json.loads(raw)
            if not isinstance(page, dict) or "error" in page or not set(page) <= {"vulns", "next_page_token"}:
                raise AdvisoryUnavailable("invalid OSV response")
            items = page.get("vulns", [])
            if not isinstance(items, list):
                raise AdvisoryUnavailable("invalid OSV records")
            for item in items:
                if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"].strip():
                    raise AdvisoryUnavailable("invalid OSV record identity")
                identifier = item["id"]
                if identifier in records and records[identifier] != item:
                    raise AdvisoryUnavailable("conflicting OSV records")
                records[identifier] = item
                if len(records) > MAX_RECORDS:
                    raise AdvisoryUnavailable("OSV record budget exceeded")
            digests.append(hashlib.sha256(raw).hexdigest())
            token = page.get("next_page_token", "")
            if not isinstance(token, str) or len(token) > 4096:
                raise AdvisoryUnavailable("invalid OSV page token")
            if not token:
                return {"schema_version": "knowledge-advisories/v1", "status": "complete",
                        "source": {"name": "OSV", "uri": URL, "page_sha256": digests},
                        "advisories": [records[key] for key in sorted(records)]}
            if token in tokens:
                raise AdvisoryUnavailable("repeated OSV page token")
            tokens.add(token)
            payload["page_token"] = token
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        raise AdvisoryUnavailable("OSV lookup unavailable") from exc
    raise AdvisoryUnavailable("OSV page budget exhausted")


class OSVProvider:
    """Compatibility facade for existing package/version/ecosystem consumers."""

    def get_vulnerabilities(self, package_name, version, ecosystem):
        return query_package(package_name, version, ecosystem)["advisories"]
