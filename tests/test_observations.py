import json
from pathlib import Path
import tempfile
import unittest

from security_knowledge_core.cve import CveDirectoryProvider, record_path
from security_knowledge_core.kev import KevProvider, refresh_kev
from security_knowledge_core.cwe import CweSnapshotProvider
from security_knowledge_core.osv_aliases import OsvAliasProvider
from security_knowledge_core.nvd import parse_response as nvd_parse
from security_knowledge_core.epss import parse_response as epss_parse
from security_knowledge_core.profile import vulnerability_profile
from security_knowledge_core.observations import SQLiteObservationStore
from security_knowledge_core.graph import SQLiteGraphStore
from test_kev import raw

ID = "CVE-2025-12345"


class ObservationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.store = SQLiteObservationStore(self.root / "observations.db")
        self.cve_root = self.root / "cves"
        path = record_path(self.cve_root, ID)
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"dataType": "CVE_RECORD", "dataVersion": "5.2",
            "cveMetadata": {"cveId": ID, "state": "PUBLISHED"}, "containers": {"cna": {}}}))
        self.kev_path = self.root / "kev.json"
        refresh_kev(self.kev_path, fetch=raw)
        self.osv_path = self.root / "osv.json"
        self.osv_path.write_text(json.dumps([{"id": "OSV-A", "aliases": [ID]}]))

    def profile(self, day="2026-01-01"):
        def nvd(identifier):
            return nvd_parse(json.dumps({"format": "NVD_CVE", "version": "2.0", "timestamp": day,
                "totalResults": 1, "startIndex": 0, "resultsPerPage": 1,
                "vulnerabilities": [{"cve": {"id": identifier}}]}).encode(), identifier)
        def epss(identifier):
            return epss_parse(json.dumps({"status": "OK", "status-code": 200, "version": "1.0",
                "total": 1, "offset": 0, "limit": 100, "data": [{"cve": identifier,
                    "epss": "0.123", "percentile": "0.987", "date": day}]}).encode(), identifier)
        return vulnerability_profile(ID, cve=CveDirectoryProvider(self.cve_root), kev=KevProvider(self.kev_path),
            cwe=CweSnapshotProvider(self.root / "missing-cwe.json"), osv=OsvAliasProvider(self.osv_path),
            online=True, nvd_lookup=nvd, epss_lookup=epss)

    def test_all_five_native_results_round_trip_and_deduplicate(self):
        profile = self.profile()
        self.assertEqual({r["status"] for r in self.store.ingest_profile(profile)["results"]}, {"stored"})
        reopened = SQLiteObservationStore(self.root / "observations.db")
        for source in ("cve", "kev", "osv", "nvd", "epss"):
            rows = reopened.history(ID, source)["observations"]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["result"], profile[source])
        self.assertEqual({r["status"] for r in reopened.ingest_profile(profile)["results"]}, {"duplicate"})

    def test_unavailable_preserves_history_and_no_fake_latest(self):
        profile = self.profile()
        self.store.ingest_profile(profile)
        profile["epss"] = {"schema_version": "knowledge-epss/v1", "identifier": ID,
                           "status": "source_unavailable", "source": None}
        result = self.store.ingest_profile(profile)
        self.assertEqual(result["results"][3]["status"], "source_unavailable")
        self.assertEqual(len(self.store.history(ID, "epss")["observations"]), 1)
        self.store.ingest_profile(self.profile("2025-12-31"))
        page = self.store.history(ID, "epss", limit=1)
        self.assertEqual(page["observations"][0]["result"]["record"]["date"], "2025-12-31")
        self.assertEqual(self.store.history(ID, "epss", before=page["next_before"])["observations"][0]["result"]["record"]["date"], "2026-01-01")

    def test_malformed_or_unrelated_rejected_before_writes(self):
        for change in (lambda p: p["osv"]["advisories"][0].update(aliases=[]),
                       lambda p: p["nvd"]["record"].update(id="CVE-2025-9999"),
                       lambda p: p["kev"]["source"].update(sha256="bad")):
            profile = self.profile()
            change(profile)
            with self.assertRaises(ValueError):
                self.store.ingest_profile(profile)
            self.assertEqual(self.store.history(ID, "cve")["observations"], [])

    def test_no_unattributed_absence_and_dedicated_database(self):
        profile = self.profile()
        profile["cve"] = {"schema_version": "knowledge-cve/v1", "identifier": ID,
                          "status": "not_in_snapshot", "source": None}
        profile["epss"] = {"status": "not_requested"}
        result = self.store.ingest_profile(profile)
        self.assertEqual(result["results"][0]["status"], "unattributed_absence")
        self.assertEqual(result["results"][3]["status"], "not_requested")
        self.assertEqual(self.store.history(ID, "cve")["observations"], [])
        graph_path = self.root / "graph.db"
        SQLiteGraphStore(graph_path)
        with self.assertRaises(ValueError):
            SQLiteObservationStore(graph_path)
