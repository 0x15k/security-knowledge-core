import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from security_knowledge_core.osv_aliases import OsvAliasProvider, build_index
from security_knowledge_core.profile import vulnerability_profile

ID = "CVE-2025-12345"


class AliasTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "osv.json"

    def write(self, records):
        raw = json.dumps(records).encode()
        self.path.write_bytes(raw)
        return raw

    def test_many_aliases_and_withdrawn_records_preserved(self):
        one = {"id": "OSV-A", "aliases": [ID, "CVE-2025-99999"], "withdrawn": "2026-01-01T00:00:00Z"}
        two = {"id": ID, "aliases": ["OSV-A"]}
        three = {"id": "OSV-B", "related": [ID]}
        raw = self.write([one, two, three, one])
        provider = OsvAliasProvider(self.path)
        result = provider.lookup(ID)
        self.assertEqual(result["advisories"], [two, one])
        self.assertEqual(result["source"]["records"], 3)
        self.assertEqual(result["source"]["sha256"], hashlib.sha256(raw).hexdigest())
        result["advisories"][1]["aliases"].clear()
        self.assertEqual(provider.lookup(ID)["advisories"], [two, one])
        self.assertEqual(provider.lookup("CVE-2025-99999")["advisories"], [one])

    def test_absence_and_unavailable(self):
        self.assertEqual(OsvAliasProvider(self.path).lookup(ID)["status"], "source_unavailable")
        self.write([])
        self.assertEqual(OsvAliasProvider(self.path).lookup(ID)["status"], "not_in_snapshot")
        self.path.write_bytes(b"bad")
        self.assertEqual(OsvAliasProvider(self.path).lookup(ID)["status"], "source_unavailable")

    def test_invalid_records_and_conflicts(self):
        for records in ([{"id": "OSV-A", "aliases": ID}], [{"id": "OSV-A", "aliases": [ID]},
                        {"id": "OSV-A", "aliases": []}], [{}]):
            with self.assertRaises(ValueError):
                build_index(json.dumps(records).encode())

    def test_profile_opt_in_preserves_native_osv_result(self):
        self.write([{"id": "OSV-A", "aliases": [ID]}])
        provider = OsvAliasProvider(self.path)
        cve = Mock()
        cve.lookup.return_value = {"status": "not_in_snapshot"}
        kev = Mock()
        kev.lookup.return_value = {"status": "not_listed"}
        cwe = Mock()
        profile = vulnerability_profile(ID, cve=cve, kev=kev, cwe=cwe)
        self.assertEqual(profile["osv"]["status"], "not_requested")
        profile = vulnerability_profile(ID, cve=cve, kev=kev, cwe=cwe, osv=provider)
        self.assertEqual(profile["osv"], provider.lookup(ID))
        cwe.lookup.assert_not_called()
