from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from security_knowledge_core.embedding_cache import SQLiteEmbeddingCache
from security_knowledge_core.graph import SQLiteGraphStore
from security_knowledge_core.transport import SearchUnavailable, build_read_service
from test_graph import record
from test_semantic import ToyProvider


class SemanticCompositionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "graph.db"
        self.store = SQLiteGraphStore(self.path)
        self.cwe = record("CWE-79").model_copy(update={"title": "Authorization"})
        self.capec = record("CAPEC-1").model_copy(update={"title": "Authorization policy"})
        self.store.replace_source("cwe", [self.cwe])
        self.store.replace_source("capec", [self.capec])

    def test_same_graph_feeds_all_modes_with_opt_in_and_reuses_cache(self):
        cache = SQLiteEmbeddingCache(self.path.with_name("vectors.db"))
        first = ToyProvider()
        original = self.path.read_bytes()
        service = build_read_service(self.path, embedding_provider=first, embedding_cache=cache)
        expected = service.lookup("CAPEC-1")["record"]
        for mode in ("lexical", "semantic", "hybrid"):
            result = service.search("authorization", mode=mode, source_id="capec")
            self.assertEqual(result["hits"][0]["record"], expected)
        self.assertEqual(self.path.read_bytes(), original)
        second = ToyProvider()
        service = build_read_service(self.path, embedding_provider=second, embedding_cache=cache)
        self.assertEqual(second.calls, 0)
        self.assertTrue(service.search("authorization", mode="hybrid")["hits"])

    def test_changed_graph_disables_stale_strict_hybrid_until_rebuilt(self):
        fixture = ToyProvider()
        service = build_read_service(self.path, embedding_provider=fixture)
        self.store.replace_source("capec", [
            self.capec.model_copy(update={"title": "Updated authorization policy"})
        ])
        calls = fixture.calls
        with self.assertRaises(SearchUnavailable):
            service.search("authorization", mode="hybrid")
        self.assertEqual(fixture.calls, calls)
        rebuilt = build_read_service(self.path, embedding_provider=fixture)
        hit = rebuilt.search("authorization", mode="hybrid", source_id="capec")["hits"][0]
        self.assertEqual(hit["record"]["title"], "Updated authorization policy")

    def test_budget_fails_before_embedding_and_db_is_required(self):
        provider = ToyProvider()
        with patch("security_knowledge_core.graph.MAX_BYTES", 1):
            with self.assertRaisesRegex(SearchUnavailable, "corpus"):
                build_read_service(self.path, embedding_provider=provider)
        self.assertEqual(provider.calls, 0)
        with self.assertRaisesRegex(ValueError, "database"):
            build_read_service(embedding_provider=provider)
        with self.assertRaises(SearchUnavailable):
            build_read_service(self.path.with_name("missing.db"), embedding_provider=provider)
        self.assertEqual(provider.calls, 0)
