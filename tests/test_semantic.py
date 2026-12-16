import math
import tempfile
import unittest
from pathlib import Path

from security_knowledge_core.graph import SQLiteGraphStore
from security_knowledge_core.search import SQLiteReferenceSearch
from security_knowledge_core.semantic import HybridReferenceSearch, SemanticReferenceSearch
from test_graph import record


class ToyProvider:
    model_id = "fixture:concepts-v1"
    dimensions = 2

    def __init__(self):
        self.calls = 0

    def embed(self, texts):
        self.calls += 1
        return [(1.0, 0.0) if any(word in text.casefold() for word in
                                  ("permissions", "authorization")) else (0.0, 1.0)
                for text in texts]


class SemanticSearchTests(unittest.TestCase):
    def setUp(self):
        self.rows = [record("CWE-284").model_copy(update={"title": "Authorization policy"}),
                     record("CWE-20").model_copy(update={"title": "Input validation"}),
                     record("MASWE-0001").model_copy(update={"title": "Permissions validation"})]
        self.provider = ToyProvider()

    def test_semantic_ranking_filter_and_provenance(self):
        index = SemanticReferenceSearch(self.rows, self.provider)
        result = index.search("permissions", source_id="cwe", limit=1)
        hit = result["hits"][0]
        self.assertEqual(result["model_id"], self.provider.model_id)
        self.assertEqual(hit["record"]["identifier"], "CWE-284")
        self.assertEqual(hit["record"]["source"], self.rows[0].source.model_dump(mode="json"))
        self.assertAlmostEqual(hit["score"], 1.0)
        self.assertTrue(result["truncated"])

    def test_validation_and_provider_drift(self):
        with self.assertRaises(ValueError):
            SemanticReferenceSearch(self.rows + [self.rows[0]], self.provider)
        with self.assertRaises(ValueError):
            SemanticReferenceSearch([self.rows[0].model_copy(update={"scope": "mobile_domain"})], self.provider)
        with self.assertRaises(ValueError):
            SemanticReferenceSearch(self.rows, self.provider, max_records=2)
        index = SemanticReferenceSearch(self.rows, self.provider)
        self.provider.model_id = "fixture:changed"
        with self.assertRaises(ValueError):
            index.search("permissions")
        for bad in ([[(math.nan, 1.0)]] * 3, [(math.inf, 1.0)] * 3, [(0.0, 0.0)] * 3,
                    [(True, 1.0)] * 3, [(1.0,)] * 3, [(1.0, 1.0)]):
            self.provider.embed = lambda texts, bad=bad: bad
            with self.assertRaises(ValueError):
                SemanticReferenceSearch(self.rows, self.provider)

    def test_hybrid_keeps_branch_ranks_and_filters_to_same_corpus(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "index.db"
            store = SQLiteGraphStore(db)
            store.replace_source("cwe", self.rows[:2] + [record("CWE-99").model_copy(
                update={"title": "Permissions permissions permissions"})])
            store.replace_source("owasp", self.rows[2:])
            lexical = SQLiteReferenceSearch(db)
            semantic = SemanticReferenceSearch(self.rows, self.provider)
            hybrid = HybridReferenceSearch(lexical, semantic, strict=False)
            result = hybrid.search("permissions", limit=2)
            hits = {h["record"]["identifier"]: h for h in result["hits"]}
            self.assertEqual(result["hits"][0]["record"]["identifier"], "MASWE-0001")
            self.assertIsNotNone(hits["MASWE-0001"]["lexical_rank"])
            self.assertIsNotNone(hits["MASWE-0001"]["semantic_rank"])
            self.assertIsNone(hits["CWE-284"]["lexical_rank"])
            self.assertNotIn("CWE-99", hits)
            self.assertEqual(hybrid.search("permissions", source_id="cwe", limit=1)
                             ["hits"][0]["record"]["identifier"], "CWE-284")

    def test_no_embedding_calls_for_invalid_query_or_empty_filter(self):
        index = SemanticReferenceSearch(self.rows[:2], self.provider)
        before = self.provider.calls
        with self.assertRaises(ValueError):
            index.search("a" * 257)
        self.assertEqual(index.search("policy", source_id="owasp")["hits"], [])
        self.assertEqual(self.provider.calls, before)

    def test_bundled_corpus_builds_and_returns_public_provenance(self):
        index = SemanticReferenceSearch.from_bundled(self.provider)
        self.assertTrue(index.sources("cwe"))
        self.assertTrue(index.sources("owasp"))
        result = index.search("authorization", source_id="owasp", limit=1)
        hit = result["hits"][0]["record"]
        self.assertEqual(hit["scope"], "public_reference")
        self.assertTrue(hit["source"]["revision"])

    def test_hybrid_does_not_fuse_stale_content_with_matching_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "graph.db"
            store = SQLiteGraphStore(path)
            stale, valid = self.rows[:2]
            changed = stale.model_copy(update={"title": "Input validation legacy"})
            store.replace_source("cwe", [changed, valid])
            semantic = SemanticReferenceSearch([stale, valid], self.provider)
            result = HybridReferenceSearch(SQLiteReferenceSearch(path), semantic, strict=False).search("input validation")
            hits = {h["record"]["identifier"]: h for h in result["hits"]}
            self.assertIsNone(hits["CWE-284"]["lexical_rank"])
            self.assertIsNotNone(hits["CWE-20"]["lexical_rank"])
            self.assertEqual(result["lexical_snapshot_mismatches"], 1)
            self.assertEqual(hits["CWE-284"]["record"]["title"], "Authorization policy")
