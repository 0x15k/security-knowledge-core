import json
import tempfile
import unittest
from pathlib import Path

from pydantic import TypeAdapter
from security_knowledge_core.contracts import ReferenceQuery, ReferenceResult
from security_knowledge_core.cwe import CweSnapshotProvider, load_snapshot
from security_knowledge_core.sync_cwe import publish_snapshot, rollback_snapshot


class CweTests(unittest.TestCase):
    def test_shared_reference_contract(self):
        provider = CweSnapshotProvider()
        for identifier in ("CWE-22", "CWE-78", "CWE-95", "CWE-502", "CWE-918", "CWE-1336"):
            with self.subTest(identifier=identifier):
                result = provider.lookup(ReferenceQuery(identifier=identifier.lower()))
                self.assertEqual(result.status, "found")
                self.assertEqual(result.record.identifier, identifier)
                self.assertEqual(result.record.scope, "public_reference")
                self.assertEqual(result.record.source.revision, "5.0")
                self.assertTrue(result.record.source.archive_sha256)
                self.assertEqual(TypeAdapter(ReferenceResult).validate_json(result.model_dump_json()), result)

    def test_missing_and_unavailable_are_distinct(self):
        query = ReferenceQuery(identifier="CWE-999999999")
        self.assertEqual(CweSnapshotProvider().lookup(query).status, "not_found")
        self.assertEqual(CweSnapshotProvider().lookup(ReferenceQuery(identifier="CVE-2020-1234")).status,
                         "source_unavailable")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snapshot.json"
            self.assertEqual(CweSnapshotProvider(path).lookup(query).status, "source_unavailable")
            path.write_text('{"schema":"wrong"}')
            self.assertEqual(CweSnapshotProvider(path).lookup(query).status, "source_unavailable")

    def test_publish_rejects_invalid_and_preserves_previous(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snapshot.json"
            original = load_snapshot()
            self.assertTrue(publish_snapshot(original, path))
            before = path.read_bytes()
            self.assertFalse(publish_snapshot(original, path))
            invalid = dict(original, names={"79": ""})
            with self.assertRaises(ValueError):
                publish_snapshot(invalid, path)
            self.assertEqual(path.read_bytes(), before)
            changed = json.loads(json.dumps(original))
            changed["source"]["revision"] = "test-revision"
            self.assertTrue(publish_snapshot(changed, path))
            self.assertEqual(load_snapshot(path)["source"]["revision"], "test-revision")
            rollback_snapshot(path)
            self.assertEqual(path.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
