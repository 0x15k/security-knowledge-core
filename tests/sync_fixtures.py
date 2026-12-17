"""Synthetic official-format fixtures for knowledge sync tests (no network)."""
import io
import json
from importlib.resources import files
from zipfile import ZipFile

from security_knowledge_core.refresh_taxonomy import ATTACK_COLLECTIONS, ATTACK_INDEX_URL, attack_url


def capec_xml(version="3.9", patterns=3, name="CAPEC", namespace="http://capec.mitre.org/capec-3", title="Fixture"):
    entries = "".join(f'<Attack_Pattern ID="{n}" Name="{title} pattern {n}" Abstraction="Standard" Status="Stable">'
                      f'<Related_Weaknesses><Related_Weakness CWE_ID="79"/></Related_Weaknesses></Attack_Pattern>'
                      for n in range(1, patterns + 1))
    return (f'<Attack_Pattern_Catalog xmlns="{namespace}" Name="{name}" Version="{version}" Date="2026-01-01">'
            f"<Attack_Patterns>{entries}</Attack_Patterns></Attack_Pattern_Catalog>")


def capec_zip(*args, member="capec_latest.xml", **kwargs):
    buffer = io.BytesIO()
    with ZipFile(buffer, "w") as archive:
        archive.writestr(member, capec_xml(*args, **kwargs))
    return buffer.getvalue()


def attack_bundle(version="20.1", techniques=4, domain="enterprise", collection=None, title="Fixture"):
    objects = [{"type": "x-mitre-collection", "spec_version": "2.1",
                "id": collection or ATTACK_COLLECTIONS[domain], "name": "Fixture ATT&CK",
                "x_mitre_version": version, "modified": "2026-01-01T00:00:00.000Z"}]
    for n in range(1, techniques + 1):
        objects.append({"type": "attack-pattern", "spec_version": "2.1", "id": f"attack-pattern--{n:04d}",
                        "name": f"{title} technique {n}",
                        "external_references": [{"source_name": "mitre-attack", "external_id": f"T{1000 + n}"}]})
    return json.dumps({"type": "bundle", "id": "bundle--fixture", "objects": objects}).encode()


def attack_index(versions=("20.1",), domain="enterprise", url=None):
    releases = [{"version": v, "url": url or attack_url(domain, v), "modified": "2026-01-01T00:00:00Z"}
                for v in versions]
    collections = [{"id": ATTACK_COLLECTIONS[domain], "name": "Fixture", "versions": releases}]
    return json.dumps({"id": "fixture", "name": "fixture", "collections": collections}).encode()


def attack_fetch(bundle, versions=("20.1",), domain="enterprise"):
    index = attack_index(versions, domain)

    def fetch(url):
        if url == ATTACK_INDEX_URL:
            return index
        if url == attack_url(domain, max(versions, key=lambda v: tuple(map(int, v.split("."))))):
            return bundle
        raise AssertionError("unexpected URL " + url)
    return fetch


def kev_catalog(day=1, count=2):
    records = [{"cveID": f"CVE-2025-{10000 + n}", "vendorProject": "fixture", "product": "fixture",
                "vulnerabilityName": "fixture", "shortDescription": "fixture", "requiredAction": "fixture",
                "dateAdded": "2026-01-01", "dueDate": "2026-01-31"} for n in range(count)]
    return json.dumps({"catalogVersion": f"2026.01.{day:02}", "dateReleased": f"2026-01-{day:02}T12:00:00Z",
                       "count": count, "vulnerabilities": records}).encode()


def cwe_snapshot(revision="5.1", extra=1):
    data = json.loads(files("security_knowledge_core").joinpath("data", "cwe_names.json").read_bytes())
    data["source"]["revision"] = revision
    for n in range(extra):
        data["names"][str(990000 + n)] = f"Fixture weakness {n}"
    return (json.dumps(data, sort_keys=True) + "\n").encode()
