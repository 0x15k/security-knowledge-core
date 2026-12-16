import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from security_knowledge_core.kev import KevProvider, refresh_kev, parse_catalog


def catalog(day=1):
    return {"catalogVersion": f"2026.01.{day:02}", "dateReleased": f"2026-01-{day:02}T12:00:00Z",
            "count": 1, "vulnerabilities": [{"cveID": "CVE-2025-12345", "vendorProject": "fixture",
            "product": "fixture", "vulnerabilityName": "fixture", "shortDescription": "fixture",
            "requiredAction": "fixture", "dateAdded": "2026-01-01", "dueDate": "2026-01-31",
            "cwes": ["CWE-79"], "forensicTriage": "No"}]}


def raw(day=1):
    return json.dumps(catalog(day)).encode()


class KevTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "kev.json"

    def test_membership_provenance_and_immutable_results(self):
        self.assertEqual(KevProvider(self.path).lookup("CVE-2025-12345")["status"], "source_unavailable")
        report = refresh_kev(self.path, fetch=raw)
        self.assertEqual(report["source"]["sha256"], hashlib.sha256(raw()).hexdigest())
        provider = KevProvider(self.path)
        hit = provider.lookup("CVE-2025-12345")
        self.assertEqual(hit["status"], "listed")
        self.assertEqual(hit["record"], catalog()["vulnerabilities"][0])
        hit["record"]["cwes"].clear()
        self.assertEqual(provider.lookup("CVE-2025-12345")["record"]["cwes"], ["CWE-79"])
        self.assertEqual(provider.lookup("CVE-2025-99999")["status"], "not_listed")

    def test_validation_and_failed_refresh_preserve_bytes(self):
        refresh_kev(self.path, fetch=raw)
        data = catalog()
        data["count"] = 2
        with self.assertRaises(ValueError):
            refresh_kev(self.path, fetch=lambda: json.dumps(data).encode())
        data["vulnerabilities"] *= 2
        with self.assertRaises(ValueError):
            parse_catalog(json.dumps(data).encode())
        self.assertEqual(self.path.read_bytes(), raw())

    def test_downgrade_conflict_and_idempotence(self):
        refresh_kev(self.path, fetch=raw)
        self.assertEqual(refresh_kev(self.path, fetch=raw)["status"], "unchanged")
        refresh_kev(self.path, fetch=lambda: raw(2))
        with self.assertRaises(ValueError):
            refresh_kev(self.path, fetch=raw)
        data = catalog(2)
        data["vulnerabilities"][0]["product"] = "changed"
        with self.assertRaises(ValueError):
            refresh_kev(self.path, fetch=lambda: json.dumps(data).encode())
        self.assertEqual(self.path.read_bytes(), raw(2))
        self.assertEqual(self.path.with_suffix(".json.previous").read_bytes(), raw())

    def test_corrupt_active_preserves_valid_previous(self):
        refresh_kev(self.path, fetch=raw)
        refresh_kev(self.path, fetch=lambda: raw(2))
        self.path.write_bytes(b"invalid")
        refresh_kev(self.path, fetch=lambda: raw(3))
        self.assertEqual(self.path.with_suffix(".json.previous").read_bytes(), raw())
