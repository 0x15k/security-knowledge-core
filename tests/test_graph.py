import sqlite3
import tempfile
import unittest
from pathlib import Path

from security_knowledge_core.contracts import KnowledgeRecord, KnowledgeRelation, KnowledgeSource, ReferenceQuery
from security_knowledge_core.graph import SQLiteGraphStore


def record(identifier, *edges, scope="public_reference"):
    return KnowledgeRecord(identifier=identifier, kind="fixture", scope=scope,
        source=KnowledgeSource(name="fixture", revision="v1"), relationships=edges)


def query(identifier):
    return ReferenceQuery(identifier=identifier)


class GraphTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "graph.db"
        self.store = SQLiteGraphStore(self.path)
        self.edge = KnowledgeRelation(source_id="CAPEC-1", target_id="CWE-79", relation="related_weakness")

    def test_persistence_and_unresolved_endpoint(self):
        self.store.replace_source("capec", [record("CAPEC-1", self.edge)])
        reopened = SQLiteGraphStore(self.path)
        self.assertEqual(reopened.lookup(query("CAPEC-1")).status, "found")
        self.assertEqual(reopened.lookup(query("CAPEC-2")).status, "not_found")
        self.assertEqual(reopened.lookup(query("CWE-79")).status, "source_unavailable")
        result = reopened.neighbors(query("CWE-79"))["assertions"][0]
        self.assertEqual(result["asserted_by"], "CAPEC-1")
        self.assertEqual(result["source"]["revision"], "v1")

    def test_replacement_removes_stale_assertions_only(self):
        self.store.replace_source("capec", [record("CAPEC-1", self.edge)])
        self.store.replace_source("cwe", [record("CWE-79")])
        self.store.replace_source("capec", [record("CAPEC-2")])
        self.assertEqual(self.store.lookup(query("CAPEC-1")).status, "not_found")
        self.assertEqual(self.store.lookup(query("CWE-79")).status, "found")
        self.assertEqual(self.store.neighbors(query("CWE-79"))["assertions"], [])

    def test_invalid_replacement_rolls_back(self):
        self.store.replace_source("capec", [record("CAPEC-1", self.edge)])
        for records in ([], [record("CAPEC-2"), record("CAPEC-3", scope="mobile_domain")],
                        [record("CWE-79")], [record("CAPEC-2", self.edge)],
                        [record("CAPEC-2", KnowledgeRelation(source_id="CAPEC-2", target_id="VULN-0001", relation="internal"))]):
            with self.assertRaises(ValueError):
                self.store.replace_source("capec", records)
            self.assertEqual(self.store.lookup(query("CAPEC-1")).status, "found")
            self.assertEqual(len(self.store.neighbors(query("CWE-79"))["assertions"]), 1)
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.replace_source("capec", [record("CAPEC-2"), record("CAPEC-2")])
        self.assertEqual(self.store.lookup(query("CAPEC-1")).status, "found")

    def test_multiple_assertions_and_bounded_query(self):
        self.store.replace_source("capec", [record("CAPEC-1", self.edge, self.edge)])
        self.store.replace_source("cwe", [record("CWE-79", self.edge)])
        result = self.store.neighbors(query("CWE-79"), limit=1)
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["assertions"]), 1)
        self.assertEqual(len(self.store.neighbors(query("CWE-79"))["assertions"]), 2)
        with self.assertRaises(ValueError):
            self.store.neighbors(query("CWE-79"), limit=0)

    def test_real_provider_projection_roundtrip(self):
        from zipfile import ZipFile
        from security_knowledge_core.capec import load_catalog
        from test_capec import XML

        archive = self.path.with_suffix(".zip")
        with ZipFile(archive, "w") as bundle:
            bundle.writestr("catalog.xml", XML)
        records, _, _ = load_catalog(archive)
        self.assertEqual(self.store.replace_source("capec", records.values()), len(records))
        self.assertEqual(self.store.lookup(query("CAPEC-1")).record, records["CAPEC-1"])
        self.assertEqual(len(self.store.neighbors(query("CWE-79"))["assertions"]), 2)
