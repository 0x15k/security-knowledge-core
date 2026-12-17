"""Guarded refreshers for official MITRE CAPEC and ATT&CK releases.

Each refresher downloads one official artifact without following redirects,
validates schema, identity and version before publication, refuses
downgrades and conflicting same-version content, and publishes atomically
with the previous valid copy kept as ``<file>.previous``.
"""
import hashlib
from io import BytesIO
import json
from pathlib import Path
import re
import tempfile
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener
import xml.etree.ElementTree as ET
from zipfile import BadZipFile, ZipFile

from .attack import MAX_BYTES as ATTACK_MAX_BYTES, load_bundle
from .capec import load_catalog
from .snapshot_io import _publication_lock, publish_locked
from .sync_cwe import MAX_ARCHIVE_BYTES, MAX_XML_BYTES



def package_version():
    from importlib.metadata import PackageNotFoundError, version
    try:
        return version("security-knowledge-core")
    except PackageNotFoundError:
        return "0+unknown"


USER_AGENT = f"security-knowledge-core/{package_version()}"
CAPEC_URL = "https://capec.mitre.org/data/archive/capec_latest.zip"
CAPEC_NAMESPACE = "http://capec.mitre.org/capec-3"
ATTACK_INDEX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json"
ATTACK_BASE_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
MAX_INDEX_BYTES = 1024 * 1024
# Pinned STIX collection identities published by MITRE for each ATT&CK domain.
ATTACK_COLLECTIONS = {
    "enterprise": "x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019",
    "mobile": "x-mitre-collection--dac0d2d7-8653-445c-9bff-82f934c1e858",
    "ics": "x-mitre-collection--90c00720-636b-4485-b342-8751d232bf09",
}
VERSION = r"[0-9]{1,4}\.[0-9]{1,4}(?:\.[0-9]{1,4})?"


def version_key(version):
    if not isinstance(version, str) or not re.fullmatch(VERSION, version):
        raise ValueError("expected a numeric release version")
    parts = tuple(map(int, version.split(".")))
    return parts + (0,) * (3 - len(parts))


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise HTTPError(req.full_url, code, "redirects are not permitted", headers, fp)


def download(url, limit, accept="*/*"):
    """Fetch one exact official URL; redirects and oversized bodies fail closed."""
    request = Request(url, headers={"Accept": accept, "User-Agent": USER_AGENT})
    with build_opener(NoRedirect()).open(request, timeout=60) as response:
        if response.status != 200 or response.geturl() != url:
            raise ValueError("unexpected official download response")
        raw = response.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("official download exceeds size limit")
    return raw


def _validate_staged(raw, output, validate):
    """Validate bytes as a file beside the destination, never at the live path."""
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".validate-") as directory:
        staged = Path(directory) / output.name
        staged.write_bytes(raw)
        return validate(staged)


def _result(status, source, entries):
    return {"schema_version": "knowledge-refresh/v1", "status": status, "source": source, "entries": entries}


# --- CAPEC -----------------------------------------------------------------

def capec_xml(raw):
    with ZipFile(BytesIO(raw)) as archive:
        entries = [entry for entry in archive.infolist() if not entry.is_dir() and entry.filename.lower().endswith(".xml")]
        if len(entries) != 1 or entries[0].file_size > MAX_XML_BYTES:
            raise ValueError("expected one bounded CAPEC XML document")
        with archive.open(entries[0]) as stream:
            xml = stream.read(MAX_XML_BYTES + 1)
    if len(xml) > MAX_XML_BYTES:
        raise ValueError("CAPEC XML exceeds size limit")
    return xml


def validate_capec(path):
    """Return (raw, provenance, entries) for a valid official CAPEC archive."""
    try:
        return _validate_capec(path)
    except (BadZipFile, ET.ParseError, KeyError, StopIteration) as exc:
        raise ValueError("invalid CAPEC archive") from exc


def _validate_capec(path):
    raw = Path(path).read_bytes()
    records, _, source = load_catalog(path)  # schema, bounds, DTD refusal, records
    xml = capec_xml(raw)
    # load_catalog has already refused DTD/entity declarations.
    _, root = next(ET.iterparse(BytesIO(xml), events=("start",)))
    if root.tag != "{%s}Attack_Pattern_Catalog" % CAPEC_NAMESPACE or root.get("Name") != "CAPEC":
        raise ValueError("archive is not the official CAPEC catalog")
    version_key(source.revision)
    provenance = {"name": "MITRE CAPEC", "uri": CAPEC_URL, "revision": source.revision,
                  "snapshot_at": source.snapshot_at, "sha256": hashlib.sha256(raw).hexdigest(),
                  "content_sha256": hashlib.sha256(xml).hexdigest()}
    return raw, provenance, len(records)


def read_valid_capec(path):
    return validate_capec(path)[0]


def refresh_capec(output: Path, *, fetch=None):
    raw = (fetch or (lambda: download(CAPEC_URL, MAX_ARCHIVE_BYTES, "application/zip")))()
    _, incoming, entries = _validate_staged(raw, output, validate_capec)
    with _publication_lock(output):
        active = None
        for path in (output, output.with_suffix(output.suffix + ".previous")):
            try:
                old_raw, old, _ = validate_capec(path)
            except (FileNotFoundError, ValueError, TypeError, RecursionError):
                continue
            if version_key(incoming["revision"]) < version_key(old["revision"]):
                raise ValueError("refusing CAPEC downgrade")
            if incoming["revision"] == old["revision"]:
                if incoming["content_sha256"] != old["content_sha256"]:
                    raise ValueError("conflicting CAPEC release content")
                if path == output:
                    # Same catalog re-zipped upstream: keep the verified active bytes.
                    active = (old_raw, old)
        if active is not None:
            return _result("unchanged", active[1], entries)
        changed = publish_locked(raw, output, read_valid_capec)
    return _result("updated" if changed else "unchanged", incoming, entries)


# --- ATT&CK ----------------------------------------------------------------

def attack_url(domain, version):
    version_key(version)
    if domain not in ATTACK_COLLECTIONS:
        raise ValueError("unknown ATT&CK domain")
    return f"{ATTACK_BASE_URL}{domain}-attack/{domain}-attack-{version}.json"


def discover_attack(domain, raw_index):
    """Select the latest release of the pinned collection from MITRE's index."""
    if len(raw_index) > MAX_INDEX_BYTES:
        raise ValueError("ATT&CK index exceeds size limit")
    index = json.loads(raw_index)
    if not isinstance(index, dict) or not isinstance(index.get("collections"), list):
        raise ValueError("invalid ATT&CK index")
    matches = [item for item in index["collections"]
               if isinstance(item, dict) and item.get("id") == ATTACK_COLLECTIONS[domain]]
    if len(matches) != 1 or not isinstance(matches[0].get("versions"), list) or not matches[0]["versions"]:
        raise ValueError("pinned ATT&CK collection missing from index")
    releases = {}
    for item in matches[0]["versions"]:
        if not isinstance(item, dict):
            raise ValueError("invalid ATT&CK index release")
        version = item.get("version")
        if isinstance(version, str) and not re.fullmatch(VERSION, version):
            continue  # pre-releases such as "11.2-beta" are never selected
        if item.get("url") != attack_url(domain, version) or version in releases:
            raise ValueError("unexpected ATT&CK release location")
        releases[version] = item
    if not releases:
        raise ValueError("no stable ATT&CK release in index")
    return max(releases, key=version_key)


def validate_attack(path, domain):
    """Return (raw, provenance, entries) for a valid official ATT&CK collection bundle."""
    try:
        return _validate_attack(path, domain)
    except (KeyError, AttributeError) as exc:
        raise ValueError("invalid ATT&CK bundle") from exc


def _validate_attack(path, domain):
    raw = Path(path).read_bytes()
    if len(raw) > ATTACK_MAX_BYTES:
        raise ValueError("ATT&CK bundle exceeds size limit")
    bundle = json.loads(raw)
    if not isinstance(bundle, dict) or not isinstance(bundle.get("objects"), list):
        raise ValueError("invalid STIX bundle")
    collections = [obj for obj in bundle["objects"] if isinstance(obj, dict) and obj.get("type") == "x-mitre-collection"]
    if len(collections) != 1 or collections[0].get("id") != ATTACK_COLLECTIONS[domain]:
        raise ValueError("bundle is not the pinned official ATT&CK collection")
    collection = collections[0]
    version = collection.get("x_mitre_version")
    version_key(version)
    if collection.get("spec_version") != "2.1":
        raise ValueError("expected STIX 2.1 ATT&CK collection")
    revision = f"{domain}-{version}"
    records = load_bundle(path, revision)
    provenance = {"name": "MITRE ATT&CK", "uri": attack_url(domain, version), "revision": revision,
                  "version": version, "domain": domain, "snapshot_at": collection.get("modified"),
                  "sha256": hashlib.sha256(raw).hexdigest()}
    return raw, provenance, len(records)


def refresh_attack(output: Path, domain="enterprise", *, fetch=None):
    if domain not in ATTACK_COLLECTIONS:
        raise ValueError("unknown ATT&CK domain")
    fetch = fetch or (lambda url: download(url, MAX_INDEX_BYTES if url == ATTACK_INDEX_URL else ATTACK_MAX_BYTES,
                                           "application/json"))
    version = discover_attack(domain, fetch(ATTACK_INDEX_URL))
    raw = fetch(attack_url(domain, version))
    _, incoming, entries = _validate_staged(raw, output, lambda path: validate_attack(path, domain))
    if incoming["version"] != version:
        raise ValueError("ATT&CK bundle version does not match the index")
    with _publication_lock(output):
        for path in (output, output.with_suffix(output.suffix + ".previous")):
            try:
                _, old, _ = validate_attack(path, domain)
            except (FileNotFoundError, ValueError, TypeError, RecursionError):
                continue
            if version_key(version) < version_key(old["version"]):
                raise ValueError("refusing ATT&CK downgrade")
            if version == old["version"] and incoming["sha256"] != old["sha256"]:
                raise ValueError("conflicting ATT&CK release content")
        changed = publish_locked(raw, output, lambda path: validate_attack(path, domain)[0])
    return _result("updated" if changed else "unchanged", incoming, entries)
