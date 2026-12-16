"""Fetch an explicitly selected official CWE release and publish it safely."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import tempfile
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener
from zipfile import BadZipFile
from xml.etree.ElementTree import ParseError

from .sync_cwe import (
    MAX_ARCHIVE_BYTES, _encode_snapshot, _publication_lock, _publish_locked,
    _read_valid_snapshot, build_snapshot,
)


def version_key(version):
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]{1,4}\.[0-9]{1,4}(?:\.[0-9]{1,4})?", version):
        raise ValueError("expected a numeric CWE release version")
    parts = tuple(map(int, version.split(".")))
    return parts + (0,) * (3 - len(parts))


def release_url(version):
    version_key(version)
    return f"https://cwe.mitre.org/data/xml/cwec_v{version}.xml.zip"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise HTTPError(req.full_url, code, "CWE redirects are not permitted", headers, fp)


def download_release(version):
    url = release_url(version)
    request = Request(url, headers={"User-Agent": "security-knowledge-core/0.1"})
    with build_opener(NoRedirect()).open(request, timeout=20) as response:
        if response.status != 200 or response.geturl() != url:
            raise ValueError("unexpected CWE download response")
        payload = response.read(MAX_ARCHIVE_BYTES + 1)
    if not payload or len(payload) > MAX_ARCHIVE_BYTES:
        raise ValueError("invalid CWE archive size")
    return payload


def refresh_release(version, output: Path, *, expected_sha256=None, fetch=download_release):
    url = release_url(version)
    requested = version_key(version)
    if expected_sha256 is not None and not re.fullmatch(r"[a-f0-9]{64}", expected_sha256):
        raise ValueError("expected a lowercase SHA-256 digest")
    archive = fetch(version)
    if not isinstance(archive, bytes) or not archive or len(archive) > MAX_ARCHIVE_BYTES:
        raise ValueError("invalid CWE archive size")
    if expected_sha256 is not None and sha256(archive).hexdigest() != expected_sha256:
        raise ValueError("CWE archive digest mismatch")
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "release.zip"
        path.write_bytes(archive)
        snapshot = build_snapshot(path, source_uri=url)
    if snapshot["source"]["revision"] != version:
        raise ValueError("CWE archive version differs from requested release")
    payload = _encode_snapshot(snapshot)
    with _publication_lock(output):
        # A valid backup is also a version floor, even after explicit rollback.
        for candidate in (output, output.with_suffix(output.suffix + ".previous")):
            try:
                old = json.loads(_read_valid_snapshot(candidate))
            except (FileNotFoundError, ValueError, TypeError, RecursionError):
                continue
            existing = version_key(old["source"]["revision"])
            if requested < existing:
                raise ValueError("refusing automatic CWE downgrade")
            if requested == existing and old != snapshot:
                raise ValueError("conflicting content for existing CWE release")
        changed = _publish_locked(payload, output)
    return {"schema_version": "knowledge-refresh/v1", "status": "updated" if changed else "unchanged",
            "source": snapshot["source"], "entries": len(snapshot["names"])}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--sha256", help="Optional independently obtained archive SHA-256")
    args = parser.parse_args(argv)
    try:
        result = refresh_release(args.version, args.out, expected_sha256=args.sha256)
    except (OSError, URLError, ValueError, BadZipFile, ParseError, KeyError, TypeError, RecursionError) as exc:
        parser.exit(2, f"CWE refresh failed: {exc}\n")
    print(json.dumps(result, sort_keys=True, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
