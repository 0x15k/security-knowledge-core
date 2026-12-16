#!/usr/bin/env python3
"""Build the bundled name snapshot from a versioned MITRE CWE XML archive."""

import argparse
from contextlib import contextmanager
import json
import os
import tempfile
import xml.etree.ElementTree as ET
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile

from .cwe import MAX_SNAPSHOT_BYTES, validate_snapshot

MAX_ARCHIVE_BYTES = 32 * 1024 * 1024
MAX_XML_BYTES = 128 * 1024 * 1024


def build_snapshot(archive: Path, *, source_uri: str) -> dict:
    with archive.open('rb') as stream:
        archive_bytes = stream.read(MAX_ARCHIVE_BYTES + 1)
    if len(archive_bytes) > MAX_ARCHIVE_BYTES:
        raise ValueError('CWE archive exceeds size limit')
    with ZipFile(BytesIO(archive_bytes)) as bundle:
        (catalog_entry,) = bundle.infolist()
        if catalog_entry.file_size > MAX_XML_BYTES:
            raise ValueError('CWE XML exceeds size limit')
        with bundle.open(catalog_entry) as catalog:
            root = ET.parse(catalog).getroot()
    if (
        root.tag.rsplit("}", 1)[-1] != "Weakness_Catalog"
        or root.attrib.get("Name") != "CWE"
    ):
        raise ValueError("Expected an official CWE Weakness_Catalog archive")
    names = {
        entry.attrib["ID"]: entry.attrib["Name"]
        for entry in root.findall("./{*}Weaknesses/{*}Weakness")
    }
    if not names:
        raise ValueError("CWE archive contains no weakness names")
    revision, snapshot_at = root.attrib["Version"], root.attrib["Date"]
    return {
        "schema": "cwe-name-snapshot/v1",
        "source": {
            "uri": source_uri,
            "revision": revision,
            "snapshot_at": snapshot_at,
            "sha256": sha256(archive_bytes).hexdigest(),
            "copyright": f"Copyright © 2006–{snapshot_at[:4]} The MITRE Corporation.",
            "terms": "https://cwe.mitre.org/about/termsofuse.html",
        },
        "names": {key: names[key] for key in sorted(names, key=int)},
    }


@contextmanager
def _publication_lock(output: Path):
    """Serialize cooperating writers on local POSIX filesystems."""
    import fcntl

    output.parent.mkdir(parents=True, exist_ok=True)
    lock_path = output.with_suffix(output.suffix + ".lock")
    with lock_path.open("a+b") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _encode_snapshot(snapshot: dict) -> bytes:
    validate_snapshot(snapshot)
    payload = (json.dumps(snapshot, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode()
    if len(payload) > MAX_SNAPSHOT_BYTES:
        raise ValueError("CWE snapshot exceeds size limit")
    return payload


def _read_valid_snapshot(path: Path) -> bytes:
    with path.open("rb") as stream:
        payload = stream.read(MAX_SNAPSHOT_BYTES + 1)
    if len(payload) > MAX_SNAPSHOT_BYTES:
        raise ValueError("CWE snapshot exceeds size limit")
    validate_snapshot(json.loads(payload))
    return payload


def _atomic_write(payload: bytes, destination: Path) -> None:
    staged = None
    try:
        with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as handle:
            staged = Path(handle.name)
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(staged, destination)
    finally:
        if staged is not None:
            staged.unlink(missing_ok=True)


def _publish_locked(payload: bytes, output: Path) -> bool:
    previous = output.with_suffix(output.suffix + ".previous")
    try:
        current = _read_valid_snapshot(output)
    except (FileNotFoundError, ValueError, TypeError, RecursionError):
        # Never replace a valid rollback copy with corrupt active bytes.
        current = None
    if current == payload:
        return False
    if current is not None:
        _atomic_write(current, previous)
    _atomic_write(payload, output)
    return True


def publish_snapshot(snapshot: dict, output: Path) -> bool:
    """Validate and serialize publication, preserving a valid rollback copy."""
    payload = _encode_snapshot(snapshot)
    with _publication_lock(output):
        return _publish_locked(payload, output)


def rollback_snapshot(output: Path) -> None:
    previous = output.with_suffix(output.suffix + ".previous")
    with _publication_lock(output):
        payload = _read_valid_snapshot(previous)
        _publish_locked(payload, output)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, nargs="?", help="Official MITRE XML ZIP")
    parser.add_argument("--source-uri", help="Official version-specific download URL")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--rollback", action="store_true")
    args = parser.parse_args()
    if args.rollback:
        rollback_snapshot(args.out)
        return
    if args.archive is None or not args.source_uri:
        parser.error("archive and --source-uri are required for an update")
    snapshot = build_snapshot(args.archive, source_uri=args.source_uri)
    publish_snapshot(snapshot, args.out)


if __name__ == "__main__":
    main()
