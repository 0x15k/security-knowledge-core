import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from security_knowledge_core.cve import CveDirectoryProvider, record_path, vulnerability_references
from security_knowledge_core.kev import KevProvider, refresh_kev
from test_kev import raw

ID = "CVE-2025-12345"


class CveTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name) / "cves"
        self.path = record_path(self.root, ID)
        self.provider = CveDirectoryProvider(self.root, revision="fixture-revision")

    def write_record(self, state="PUBLISHED", identifier=ID):
        data = {"dataType": "CVE_RECORD", "dataVersion": "5.2",
                "cveMetadata": {"cveId": identifier, "state": state},
                "containers": {"cna": {"descriptions": [{"lang": "en", "value": "fixture"}]}}}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_bytes(json.dumps(data).encode())
        return data

    def test_native_record_and_digest(self):
        data = self.write_record()
        result = self.provider.lookup(ID)
        self.assertEqual(result["status"], "published")
        self.assertEqual(result["record"], data)
        self.assertEqual(result["source"]["sha256"], hashlib.sha256(self.path.read_bytes()).hexdigest())
        self.assertEqual(result["source"]["revision"], "fixture-revision")

    def test_rejected_is_not_published(self):
        self.write_record("REJECTED")
        self.assertEqual(self.provider.lookup(ID)["status"], "rejected")

    def test_missing_and_corrupt_are_distinct(self):
        self.assertEqual(self.provider.lookup(ID)["status"], "source_unavailable")
        self.root.mkdir()
        self.assertEqual(self.provider.lookup(ID)["status"], "not_in_snapshot")
        self.write_record(identifier="CVE-2025-99999")
        self.assertEqual(self.provider.lookup(ID)["status"], "source_unavailable")
        self.path.write_bytes(b"invalid")
        self.assertEqual(self.provider.lookup(ID)["status"], "source_unavailable")

    def test_path_validation_and_layout(self):
        self.assertEqual(self.path.relative_to(self.root).as_posix(), "2025/12xxx/CVE-2025-12345.json")
        self.assertEqual(record_path(self.root, "CVE-1999-0001").parent.name, "0xxx")
        with self.assertRaises(ValueError):
            record_path(self.root, "../../private")

    def test_kev_and_cve_keep_independent_status(self):
        self.write_record("REJECTED")
        path = self.root.parent / "kev.json"
        refresh_kev(path, fetch=raw)
        result = vulnerability_references(ID, cve=self.provider, kev=KevProvider(path))
        self.assertEqual(result["cve"]["status"], "rejected")
        self.assertEqual(result["kev"]["status"], "listed")
        self.assertNotIn("security_verdict", result)
