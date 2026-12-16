from contextlib import closing
import sqlite3
import tempfile
import unittest
from pathlib import Path

from security_knowledge_core.embedding_cache import SQLiteEmbeddingCache
from security_knowledge_core.semantic import SemanticReferenceSearch
from test_graph import record


class CountingProvider:
    model_id = "offline:fixture-v1"
    dimensions = 2

    def __init__(self):
        self.batches = []

    def embed(self, texts):
        self.batches.append(tuple(texts))
        return [(1.0, 2.0)] * len(texts)


class CacheTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "vectors.db"
        self.provider = CountingProvider()
        self.a = record("CWE-20").model_copy(update={"title": "Input validation"})
        self.b = record("CWE-284").model_copy(update={"title": "Access control"})

    def build(self, rows, *, capacity=100):
        return SemanticReferenceSearch(rows, self.provider,
                                       cache=SQLiteEmbeddingCache(self.path, max_entries=capacity))

    def test_reopen_reuses_vectors_and_changes_only_reembed_one(self):
        self.build([self.a, self.b])
        self.build([self.b, self.a])
        self.assertEqual(len(self.provider.batches), 1)
        changed = self.b.model_copy(update={"title": "Authorization"})
        current = self.build([changed, self.a])
        self.assertEqual(len(self.provider.batches), 2)
        self.assertEqual(len(self.provider.batches[-1]), 1)
        self.assertIn("Authorization", self.provider.batches[-1][0])
        self.assertEqual(current.sources()["CWE-284"].title, "Authorization")
        self.assertNotIn("CWE-284", self.build([self.a]).sources())

    def test_model_revision_isolation_and_query_not_cached(self):
        self.build([self.a, self.b])
        self.provider.model_id = "offline:fixture-v2"
        index = self.build([self.a, self.b])
        self.assertEqual(len(self.provider.batches), 2)
        index.search("private query sentinel")
        index.search("private query sentinel")
        self.assertEqual(self.provider.batches[-2:], [("private query sentinel",)] * 2)
        with closing(sqlite3.connect(self.path)) as db, db:
            self.assertEqual(db.execute("SELECT count(*) FROM vectors").fetchone()[0], 4)

    def test_capacity_and_corrupt_vector_recovery(self):
        self.build([self.a, self.b], capacity=1)
        with closing(sqlite3.connect(self.path)) as db, db:
            self.assertEqual(db.execute("SELECT count(*) FROM vectors").fetchone()[0], 1)
            db.execute("UPDATE vectors SET vector=x'01'")
        self.build([self.b], capacity=1)
        self.assertEqual(len(self.provider.batches), 2)

    def test_unrelated_database_is_not_modified(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TABLE external_data(x)")
        with self.assertRaises(ValueError):
            SQLiteEmbeddingCache(self.path)
        with closing(sqlite3.connect(self.path)) as db, db:
            self.assertEqual(db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall(),
                             [("external_data",)])
