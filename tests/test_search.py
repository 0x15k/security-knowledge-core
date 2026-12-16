from contextlib import closing
import sqlite3
import tempfile
import unittest
from pathlib import Path

from security_knowledge_core.graph import SQLiteGraphStore, SCHEMA
from security_knowledge_core.search import SQLiteReferenceSearch, match_expression
from test_graph import record


class SearchTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "graph.db"
        self.store = SQLiteGraphStore(self.path)
        self.searcher = SQLiteReferenceSearch(self.path)
        self.store.replace_source("cwe", [
            record("CWE-79").model_copy(update={"title": "Cross site scripting"}),
            record("CWE-89").model_copy(update={"title": "SQL injection"})])
        self.store.replace_source("owasp", [
            record("MASWE-0001").model_copy(update={"title": "SQL injection", "statement": "Database access"})])

    def ids(self, query, **kwargs):
        return [hit["record"]["identifier"] for hit in self.searcher.search(query, **kwargs)["hits"]]

    def test_lexical_id_and_filter(self):
        self.assertEqual(self.ids("cross scripting"), ["CWE-79"])
        self.assertEqual(self.ids("CWE-89"), ["CWE-89"])
        self.assertEqual(self.ids("SQL injection", source_id="owasp"), ["MASWE-0001"])
        self.assertTrue(self.searcher.search("SQL", limit=1)["truncated"])

    def test_replacement_and_rollback_are_atomic(self):
        self.store.replace_source("cwe", [record("CWE-20").model_copy(update={"title": "Input validation"})])
        self.assertEqual(self.ids("scripting"), [])
        self.assertEqual(self.ids("validation"), ["CWE-20"])
        with self.assertRaises(ValueError):
            self.store.replace_source("cwe", [record("CWE-22"), record("VULN-0001")])
        self.assertEqual(self.ids("validation"), ["CWE-20"])

    def test_literal_query_and_budgets(self):
        self.assertEqual(match_expression('SQL OR "injection"*'), '"SQL" AND "OR" AND "injection"')
        self.assertEqual(self.ids("SQL OR scripting"), [])
        for value in ("", "*", "a" * 257, "x " * 17):
            with self.assertRaises(ValueError):
                self.ids(value)
        with self.assertRaises(ValueError):
            self.ids("SQL", limit=101)

    def test_migration_from_v1(self):
        legacy = self.path.with_name("legacy.db")
        with closing(sqlite3.connect(legacy)) as db, db:
            db.executescript(SCHEMA)
            db.execute("PRAGMA user_version=1")
            db.execute("INSERT INTO sources VALUES ('cwe')")
            payload = record("CWE-79").model_copy(update={"title": "Legacy scripting"}).model_dump_json()
            db.execute("INSERT INTO records VALUES (?,?,?)", ("CWE-79", "cwe", payload))
        SQLiteGraphStore(legacy)
        result = SQLiteReferenceSearch(legacy).search("legacy")
        self.assertEqual(result["hits"][0]["record"]["identifier"], "CWE-79")
        SQLiteGraphStore(legacy)
        self.assertEqual(len(SQLiteReferenceSearch(legacy).search("legacy")["hits"]), 1)

    def test_read_only_missing_path(self):
        missing = self.path.with_name("absent.db")
        with self.assertRaises(sqlite3.OperationalError):
            SQLiteReferenceSearch(missing).search("SQL")
        self.assertFalse(missing.exists())
