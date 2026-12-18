import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

from security_knowledge_core.refresh import PROVIDERS, providers
from security_knowledge_core.refresh_taxonomy import (
    ATTACK_INDEX_URL, CAPEC_URL, attack_url, discover_attack, download, refresh_attack, refresh_capec)
from sync_fixtures import attack_bundle, attack_fetch, attack_index, capec_zip


class CapecRefreshTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "capec.zip"

    def refresh(self, raw):
        return refresh_capec(self.path, fetch=lambda: raw)

    def test_publishes_validated_release_with_provenance(self):
        raw = capec_zip("3.9")
        report = self.refresh(raw)
        self.assertEqual(report["status"], "updated")
        self.assertEqual(report["entries"], 3)
        self.assertEqual(report["source"]["revision"], "3.9")
        self.assertEqual(report["source"]["uri"], CAPEC_URL)
        self.assertEqual(report["source"]["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(self.path.read_bytes(), raw)
        self.assertEqual(self.refresh(raw)["status"], "unchanged")

    def test_rezipped_identical_catalog_is_unchanged(self):
        self.refresh(capec_zip("3.9"))
        active = self.path.read_bytes()
        self.assertEqual(self.refresh(capec_zip("3.9", member="renamed.xml"))["status"], "unchanged")
        self.assertEqual(self.path.read_bytes(), active)

    def test_newer_release_keeps_previous_copy(self):
        first = capec_zip("3.9")
        self.refresh(first)
        self.assertEqual(self.refresh(capec_zip("3.10", patterns=4))["status"], "updated")
        self.assertEqual(self.path.with_suffix(".zip.previous").read_bytes(), first)

    def test_downgrade_conflict_and_identity_are_refused_without_changes(self):
        raw = capec_zip("3.9")
        self.refresh(raw)
        for bad in (capec_zip("3.8"), capec_zip("3.9", title="Changed"), capec_zip("4.0", name="NOT-CAPEC"),
                    capec_zip("4.0", namespace="http://example.invalid/capec"), b"not a zip",
                    capec_zip("not-a-version")):
            with self.assertRaises(ValueError):
                self.refresh(bad)
            self.assertEqual(self.path.read_bytes(), raw)
        self.assertEqual(sorted(p.name for p in self.path.parent.iterdir()), ["capec.zip", "capec.zip.lock"])


class AttackRefreshTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "attack-enterprise.json"

    def test_selects_latest_stable_release_of_pinned_collection(self):
        index = attack_index(("19.1", "20.1", "20.0"))
        self.assertEqual(discover_attack("enterprise", index), "20.1")
        data = json.loads(index)
        data["collections"][0]["versions"].append({"version": "21.0-beta", "url": "https://example.invalid/x.json"})
        self.assertEqual(discover_attack("enterprise", json.dumps(data).encode()), "20.1")
        with self.assertRaises(ValueError):
            discover_attack("mobile", index)
        with self.assertRaises(ValueError):
            discover_attack("enterprise", attack_index(url="https://example.invalid/enterprise-attack-20.1.json"))

    def test_refresh_updates_then_unchanged(self):
        bundle = attack_bundle("20.1")
        report = refresh_attack(self.path, fetch=attack_fetch(bundle))
        self.assertEqual((report["status"], report["entries"]), ("updated", 4))
        self.assertEqual(report["source"]["revision"], "enterprise-20.1")
        self.assertEqual(report["source"]["uri"], attack_url("enterprise", "20.1"))
        self.assertEqual(refresh_attack(self.path, fetch=attack_fetch(bundle))["status"], "unchanged")

    def test_identity_version_downgrade_and_conflict_are_refused(self):
        bundle = attack_bundle("20.1")
        refresh_attack(self.path, fetch=attack_fetch(bundle))
        cases = [attack_fetch(attack_bundle("20.1", collection="x-mitre-collection--other"), ("20.1",)),
                 attack_fetch(attack_bundle("20.0"), ("20.1",)),  # bundle disagrees with index
                 attack_fetch(attack_bundle("20.0"), ("20.0",)),  # downgrade
                 attack_fetch(attack_bundle("20.1", title="Changed"), ("20.1",)),  # same version, other bytes
                 attack_fetch(attack_bundle("20.2", domain="mobile"), ("20.2",))]
        for fetch in cases:
            with self.assertRaises(ValueError):
                refresh_attack(self.path, fetch=fetch)
            self.assertEqual(self.path.read_bytes(), bundle)


class DownloadTests(unittest.TestCase):
    def test_redirects_and_oversized_bodies_fail_closed(self):
        response = MagicMock(status=200)
        response.geturl.return_value = "https://example.invalid/elsewhere"
        response.__enter__.return_value = response
        opener = MagicMock()
        opener.open.return_value = response
        with patch("security_knowledge_core.refresh_taxonomy.build_opener", return_value=opener):
            with self.assertRaises(ValueError):
                download(CAPEC_URL, 10)
            response.geturl.return_value = CAPEC_URL
            response.read.return_value = b"x" * 11
            with self.assertRaises(ValueError):
                download(CAPEC_URL, 10)
            response.read.return_value = b"ok"
            self.assertEqual(download(CAPEC_URL, 10), b"ok")
        handler = __import__("security_knowledge_core.refresh_taxonomy", fromlist=["NoRedirect"]).NoRedirect()
        with self.assertRaises(HTTPError):
            handler.redirect_request(MagicMock(full_url=ATTACK_INDEX_URL), None, 302, "Found", {}, "https://x")


class RegistryTests(unittest.TestCase):
    def test_refresh_once_registers_official_taxonomy_providers(self):
        self.assertEqual(sorted(PROVIDERS), ["attack", "capec", "cwe", "kev", "owasp"])
        with self.assertRaises(ValueError):
            providers("unknown")


if __name__ == "__main__":
    unittest.main()
