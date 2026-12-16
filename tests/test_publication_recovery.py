import concurrent.futures
import tempfile
import unittest
from pathlib import Path

from security_knowledge_core.cwe import load_snapshot
from security_knowledge_core.sync_cwe import publish_snapshot, rollback_snapshot


def snapshot(revision):
    return {
        "schema": "cwe-name-snapshot/v1",
        "source": {"uri": "https://example.invalid/cwe.zip", "revision": revision,
                   "snapshot_at": "2026-01-01", "sha256": "a" * 64,
                   "copyright": "fixture", "terms": "fixture"},
        "names": {"79": revision},
    }


class PublicationRecoveryTests(unittest.TestCase):
    def test_corrupt_active_does_not_poison_rollback(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cwe.json"
            previous = path.with_suffix(".json.previous")
            publish_snapshot(snapshot("one"), path)
            publish_snapshot(snapshot("two"), path)
            path.write_bytes(b"corrupt")
            publish_snapshot(snapshot("three"), path)
            self.assertEqual(load_snapshot(previous)["source"]["revision"], "one")
            rollback_snapshot(path)
            self.assertEqual(load_snapshot(path)["source"]["revision"], "one")

    def test_rollback_restores_corrupt_active_without_losing_backup(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cwe.json"
            previous = path.with_suffix(".json.previous")
            publish_snapshot(snapshot("one"), path)
            publish_snapshot(snapshot("two"), path)
            path.write_bytes(b"corrupt")
            rollback_snapshot(path)
            self.assertEqual(load_snapshot(path), load_snapshot(previous))

    def test_concurrent_publication_keeps_distinct_valid_snapshots(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cwe.json"
            previous = path.with_suffix(".json.previous")
            publish_snapshot(snapshot("initial"), path)
            revisions = [str(i) for i in range(16)]
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
                results = list(executor.map(lambda revision: publish_snapshot(snapshot(revision), path), revisions))
            self.assertTrue(all(results))
            active, backup = load_snapshot(path), load_snapshot(previous)
            self.assertIn(active["source"]["revision"], revisions)
            self.assertIn(backup["source"]["revision"], revisions)
            self.assertNotEqual(active, backup)

    def test_corrupt_backup_does_not_replace_active(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cwe.json"
            previous = path.with_suffix(".json.previous")
            publish_snapshot(snapshot("one"), path)
            previous.write_bytes(b"corrupt")
            before = path.read_bytes()
            with self.assertRaises(ValueError):
                rollback_snapshot(path)
            self.assertEqual(path.read_bytes(), before)
