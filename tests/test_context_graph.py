import tempfile
import unittest
from pathlib import Path

from security_knowledge_core.context_graph import vulnerability_context
from security_knowledge_core.contracts import KnowledgeRelation
from security_knowledge_core.graph import SQLiteGraphStore
from security_knowledge_core.observations import SQLiteObservationStore
from test_graph import record

ID = "CVE-2025-12345"


class ContextTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.graph = SQLiteGraphStore(root / "graph.db")
        self.observations = SQLiteObservationStore(root / "observations.db")
        self.profile = {"schema_version": "knowledge-vulnerability-profile/v1", "identifier": ID,
                        **{key: {"status": "not_requested"} for key in ("cve", "kev", "nvd", "epss", "osv")}}
        self.profile["kev"] = {"schema_version": "knowledge-kev/v1", "identifier": ID, "status": "listed",
                               "source": {"sha256": "a" * 64}, "record": {"cveID": ID, "cwes": ["CWE-79"]}}
        self.observations.ingest_profile(self.profile)
        self.graph.replace_source("cwe", [record("CWE-79")])
        self.graph.replace_source("capec", [record("CAPEC-1",
            KnowledgeRelation(source_id="CAPEC-1", target_id="CWE-79", relation="related_weakness"),
            KnowledgeRelation(source_id="CAPEC-1", target_id="ATTACK-T1059", relation="taxonomy_mapping"))])
        self.graph.replace_source("owasp", [record("MASWE-0001",
            KnowledgeRelation(source_id="MASWE-0001", target_id="CWE-79", relation="maps_to_cwe"))])

    def context(self, **kwargs):
        return vulnerability_context(ID, graph=self.graph, observations=self.observations, **kwargs)

    def test_cross_store_paths_and_provenance(self):
        result = self.context()
        nodes = {n["identifier"]: n for n in result["nodes"]}
        self.assertEqual(set(nodes), {ID, "CWE-79", "CAPEC-1", "MASWE-0001", "ATTACK-T1059"})
        self.assertEqual(nodes["ATTACK-T1059"]["status"], "source_unavailable")
        self.assertEqual(nodes["ATTACK-T1059"]["depth"], 3)
        self.assertEqual(len(result["assertions"]), 4)
        self.assertEqual(result["assertions"][0]["observation_sequence"], result["inputs"]["kev"]["sequence"])
        self.assertEqual(result["selection"], "most_recently_received_per_source")
        self.assertEqual(result["consistency"], "independent_reads")

    def test_limits_and_cycles(self):
        self.assertEqual(len(self.context(depth=1)["nodes"]), 2)
        result = self.context(max_nodes=2)
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["nodes"]), 2)
        result = self.context(max_edges=1)
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["assertions"]), 1)
        self.assertTrue(self.context(per_node=1)["truncated"])
        with self.assertRaises(ValueError):
            self.context(depth=0)

    def test_new_received_absence_does_not_reuse_prior_edge(self):
        self.profile["kev"] = {"schema_version": "knowledge-kev/v1", "identifier": ID,
                               "status": "not_listed", "source": {"sha256": "b" * 64}}
        self.observations.ingest_profile(self.profile)
        result = self.context()
        self.assertEqual(len(result["nodes"]), 1)
        self.assertEqual(result["inputs"]["kev"]["status"], "not_listed")
        self.assertEqual(result["inputs"]["cve"]["status"], "no_observation")
        self.assertEqual(len(self.observations.history(ID, "kev")["observations"]), 2)

    def test_invalid_identifier(self):
        with self.assertRaises(ValueError):
            vulnerability_context("../private", graph=self.graph, observations=self.observations)
