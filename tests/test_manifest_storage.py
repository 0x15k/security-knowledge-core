import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from security_knowledge_core.corpus import CorpusMismatchError, corpus_manifest
from security_knowledge_core.graph import FTS_SCHEMA, SCHEMA, SQLiteGraphStore
from security_knowledge_core.search import SQLiteReferenceSearch
from security_knowledge_core.semantic import HybridReferenceSearch, SemanticReferenceSearch
from test_corpus_consistency import Encoder
from test_graph import record


class ManifestStorageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "graph.db"
        self.a = record("CWE-79").model_copy(update={"title": "Cross site scripting"})
        self.b = record("CWE-89").model_copy(update={"title": "SQL injection"})

    def manifest(self, source_id=None):
        return SQLiteReferenceSearch(self.path).search_with_manifest(
            "SQL", source_id=source_id)["corpus_manifest"]

    def test_v2_read_compatibility_and_atomic_migration(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript(SCHEMA + FTS_SCHEMA + "PRAGMA user_version=2;")
            db.execute("INSERT INTO sources VALUES ('cwe')")
            db.execute("INSERT INTO records VALUES (?,?,?)", (self.a.identifier, "cwe", self.a.model_dump_json()))
        expected = corpus_manifest([self.a])
        self.assertEqual(self.manifest(), expected)
        with patch("security_knowledge_core.graph.rebuild_manifests", side_effect=RuntimeError("interrupted")):
            with self.assertRaises(RuntimeError):
                SQLiteGraphStore(self.path)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 2)
        SQLiteGraphStore(self.path)
        self.assertEqual(self.manifest(), expected)
        self.assertEqual(self.manifest("owasp"), corpus_manifest([]))
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 3)

    def test_query_does_not_rehash_corpus(self):
        store = SQLiteGraphStore(self.path)
        store.replace_source("cwe", [self.a, self.b])
        semantic = SemanticReferenceSearch([self.a, self.b], Encoder())
        hybrid = HybridReferenceSearch(SQLiteReferenceSearch(self.path), semantic)
        with patch("security_knowledge_core.sqlite_manifest.scan_manifest", side_effect=AssertionError("scan")), \
                patch("security_knowledge_core.semantic.corpus_manifest", side_effect=AssertionError("rehash")):
            self.assertEqual(hybrid.search("SQL")["corpus_consistency"], "verified")
        exported = semantic.manifest()
        exported["records"] = 0
        self.assertEqual(semantic.manifest()["records"], 2)

    def test_rollback_preserves_manifest_and_hits(self):
        store = SQLiteGraphStore(self.path)
        store.replace_source("cwe", [self.b])
        original = self.manifest()
        with patch("security_knowledge_core.graph.rebuild_manifests", side_effect=RuntimeError("interrupted")):
            with self.assertRaises(RuntimeError):
                store.replace_source("cwe", [self.a])
        self.assertEqual(self.manifest(), original)
        self.assertEqual(SQLiteReferenceSearch(self.path).search("SQL")["hits"][0]["record"]["identifier"], "CWE-89")

    def test_direct_update_invalidates_manifests_without_stale_fts(self):
        store = SQLiteGraphStore(self.path)
        store.replace_source("cwe", [self.a, self.b])
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE records SET payload=? WHERE identifier=?",
                       (self.b.model_copy(update={"title": "Updated database title"}).model_dump_json(), self.b.identifier))
        for source in (None, "cwe"):
            with self.assertRaises(CorpusMismatchError):
                self.manifest(source)
        self.assertEqual(self.manifest("owasp"), corpus_manifest([]))
        self.assertEqual(SQLiteReferenceSearch(self.path).search("SQL")["hits"], [])
        store.replace_source("cwe", [self.a, self.b])
        self.assertEqual(self.manifest(), corpus_manifest([self.a, self.b]))

    def test_over_budget_keeps_lexical_search_and_rejects_strict(self):
        store = SQLiteGraphStore(self.path)
        with patch("security_knowledge_core.corpus.MAX_RECORDS", 1):
            self.assertEqual(store.replace_source("cwe", [self.a, self.b]), 2)
        with self.assertRaises(CorpusMismatchError):
            self.manifest()
        self.assertEqual(len(SQLiteReferenceSearch(self.path).search("SQL")["hits"]), 1)
        store.replace_source("cwe", [self.b])
        self.assertEqual(self.manifest(), corpus_manifest([self.b]))

    def test_missing_manifest_fails_closed(self):
        store = SQLiteGraphStore(self.path)
        store.replace_source("cwe", [self.b])
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM corpus_manifests WHERE selection='*'")
        with self.assertRaises(CorpusMismatchError):
            self.manifest()
        self.assertEqual(self.manifest("cwe"), corpus_manifest([self.b]))
