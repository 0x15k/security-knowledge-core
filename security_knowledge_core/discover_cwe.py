"""Discover the current MITRE CWE release and reuse the guarded refresh path."""
import argparse
import json
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, build_opener
from xml.etree.ElementTree import ParseError
from zipfile import BadZipFile

from .refresh_cwe import NoRedirect, refresh_release, version_key
from .sync_cwe import _publication_lock, _read_valid_snapshot

VERSION_URL = "https://cwe-api.mitre.org/api/v1/cwe/version"
MAX_VERSION_BYTES = 16 * 1024


def discover_release():
    request = Request(VERSION_URL, headers={"Accept": "application/json",
                                            "User-Agent": "security-knowledge-core/0.1"})
    with build_opener(NoRedirect()).open(request, timeout=20) as response:
        if response.status != 200 or response.geturl() != VERSION_URL:
            raise ValueError("unexpected CWE version response")
        raw = response.read(MAX_VERSION_BYTES + 1)
    if len(raw) > MAX_VERSION_BYTES:
        raise ValueError("CWE version response exceeds size limit")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("invalid CWE version response")
    version = data.get("ContentVersion")
    version_key(version)
    return version


def refresh_latest(output: Path, *, discover=discover_release, refresh=refresh_release):
    version = discover()
    requested = version_key(version)
    with _publication_lock(output):
        active = None
        for path in (output, output.with_suffix(output.suffix + ".previous")):
            try:
                snapshot = json.loads(_read_valid_snapshot(path))
            except (FileNotFoundError, ValueError, TypeError, RecursionError):
                continue
            existing = version_key(snapshot["source"]["revision"])
            if requested < existing:
                raise ValueError("upstream version is older than a valid local snapshot")
            if path == output:
                active = snapshot
        if active is not None and active["source"]["revision"] == version:
            return {"schema_version": "knowledge-refresh/v1", "status": "unchanged",
                    "source": active["source"], "entries": len(active["names"])}
    # The refresher repeats the version-floor check under its publication lock.
    return refresh(version, output)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = refresh_latest(args.out)
    except (OSError, URLError, ValueError, TypeError, KeyError, BadZipFile, ParseError, RecursionError) as exc:
        parser.exit(2, f"CWE discovery or refresh failed: {exc}\n")
    print(json.dumps(result, sort_keys=True, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
