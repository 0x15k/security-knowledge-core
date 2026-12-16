import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import URLError

from security_knowledge_core.discover_cwe import VERSION_URL, discover_release, refresh_latest
from security_knowledge_core.refresh_cwe import refresh_release
from security_knowledge_core.sync_cwe import rollback_snapshot
from test_refresh_cwe import release


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "cwe.json"

    def refresh(self, version, output):
        return refresh_release(version, output, fetch=release)

    def test_discovery_validates_official_response(self):
        with patch("security_knowledge_core.discover_cwe.build_opener") as opener:
            response = opener.return_value.open.return_value.__enter__.return_value
            response.status = 200
            response.geturl.return_value = VERSION_URL
            response.read.return_value = json.dumps({"ContentVersion": "5.1"}).encode()
            self.assertEqual(discover_release(), "5.1")
            for raw in (b'{}', b'[]', b'{"ContentVersion":"https://example.invalid"}', b'x' * 16385):
                response.read.return_value = raw
                with self.assertRaises(ValueError):
                    discover_release()
            response.geturl.return_value = "https://example.invalid"
            with self.assertRaises(ValueError):
                discover_release()

    def test_refresh_only_for_new_or_missing_release(self):
        result = refresh_latest(self.path, discover=lambda: "5.0", refresh=self.refresh)
        self.assertEqual(result["status"], "updated")
        result = refresh_latest(self.path, discover=lambda: "5.0",
                                refresh=lambda *_: self.fail("redundant download"))
        self.assertEqual(result["status"], "unchanged")
        result = refresh_latest(self.path, discover=lambda: "5.1", refresh=self.refresh)
        self.assertEqual(result["source"]["revision"], "5.1")

    def test_stale_upstream_and_failed_discovery_preserve_active(self):
        self.refresh("5.0", self.path)
        self.refresh("5.1", self.path)
        rollback_snapshot(self.path)
        before = self.path.read_bytes()
        with self.assertRaises(ValueError):
            refresh_latest(self.path, discover=lambda: "5.0", refresh=self.refresh)
        def unavailable():
            raise URLError("offline")
        with self.assertRaises(URLError):
            refresh_latest(self.path, discover=unavailable, refresh=self.refresh)
        self.assertEqual(self.path.read_bytes(), before)
