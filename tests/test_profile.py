import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from security_knowledge_core.contracts import ReferenceMiss
from security_knowledge_core.cve import CveDirectoryProvider, record_path
from security_knowledge_core.kev import KevProvider, refresh_kev
from security_knowledge_core.profile import vulnerability_profile
from test_kev import raw

ID = "CVE-2025-12345"


class ProfileTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.path = record_path(root / "cves", ID)
        self.path.parent.mkdir(parents=True)
        self.path.write_text(json.dumps({"dataType": "CVE_RECORD", "dataVersion": "5.2",
            "cveMetadata": {"cveId": ID, "state": "PUBLISHED"}, "containers": {
                "cna": {"problemTypes": [{"descriptions": [{"cweId": "CWE-79"}, {"cweId": "CWE-89"}]}]},
                "adp": [{"problemTypes": [{"descriptions": [{"cweId": "CWE-79"}]}]}]}}))
        kev_path = root / "kev.json"
        refresh_kev(kev_path, fetch=raw)
        self.cwe = Mock()
        self.cwe.lookup.side_effect = lambda query: ReferenceMiss(identifier=query.identifier, status="not_found")
        self.providers = dict(cve=CveDirectoryProvider(root / "cves"), kev=KevProvider(kev_path), cwe=self.cwe)

    def test_offline_default_deduplicates_and_preserves_attribution(self):
        forbidden = Mock(side_effect=AssertionError("unexpected online query"))
        result = vulnerability_profile(ID, **self.providers, nvd_lookup=forbidden, epss_lookup=forbidden)
        forbidden.assert_not_called()
        self.assertEqual(result["nvd"]["status"], "not_requested")
        self.assertEqual(result["epss"]["status"], "not_requested")
        self.assertEqual(result["cwe_relationships"], [{"identifier": "CWE-79", "source_id": "cve"},
            {"identifier": "CWE-79", "source_id": "kev"}, {"identifier": "CWE-89", "source_id": "cve"}])
        self.assertEqual(self.cwe.lookup.call_count, 2)

    def test_online_preserves_independent_status_and_native_record(self):
        nvd = Mock(return_value={"status": "found", "record": {"weaknesses": [{"description": [
            {"value": "CWE-89"}, {"value": "NVD-CWE-noinfo"}]}], "metrics": {}}})
        epss = Mock(return_value={"status": "source_unavailable"})
        result = vulnerability_profile(ID, **self.providers, online=True, nvd_lookup=nvd, epss_lookup=epss)
        nvd.assert_called_once_with(ID)
        epss.assert_called_once_with(ID)
        self.assertEqual(result["epss"]["status"], "source_unavailable")
        self.assertIn({"identifier": "CWE-89", "source_id": "nvd"}, result["cwe_relationships"])
        self.assertEqual(result["nvd"], nvd.return_value)
        self.assertEqual(result["kev"]["status"], "listed")

    def test_invalid_input_precedes_provider_calls(self):
        with self.assertRaises(ValueError):
            vulnerability_profile("../private", **self.providers)
        self.cwe.lookup.assert_not_called()
