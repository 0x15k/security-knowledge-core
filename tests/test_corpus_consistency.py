from contextlib import closing
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from security_knowledge_core.corpus import CorpusMismatchError, corpus_manifest
from security_knowledge_core.graph import SQLiteGraphStore
from security_knowledge_core.search import SQLiteReferenceSearch
from security_knowledge_core.sqlite_manifest import read_manifest
from security_knowledge_core.semantic import HybridReferenceSearch, SemanticReferenceSearch
from security_knowledge_core.transport import ReferenceReadService, SearchUnavailable
from test_graph import record


class Encoder:
    model_id = "fixture:corpus-v1"
    dimensions = 2

    def __init__(self):
        self.calls = 0

    def embed(self, texts):
        self.calls += 1
        return [(1.0, 1.0)] * len(texts)


class CorpusTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "graph.db"
        self.store = SQLiteGraphStore(self.path)
        self.a = record("CWE-79").model_copy(update={"title": "Cross site scripting"})
        self.b = record("CWE-89").model_copy(update={"title": "SQL injection"})
        self.c = record("MASWE-0001").model_copy(update={"title": "Mobile input validation"})
        self.store.replace_source("cwe", [self.a, self.b])
        self.store.replace_source("owasp", [self.c])
        self.encoder = Encoder()
        self.semantic = SemanticReferenceSearch([self.c, self.b, self.a], self.encoder)
        self.lexical = SQLiteReferenceSearch(self.path)
        self.hybrid = HybridReferenceSearch(self.lexical, self.semantic)

    def test_manifest_is_order_independent_and_checks_full_record(self):
        self.assertEqual(corpus_manifest([self.a, self.b]), corpus_manifest([self.b, self.a]))
        self.assertNotEqual(corpus_manifest([self.a]), corpus_manifest([self.a.model_copy(update={"statement": "new"})]))
        with self.assertRaises(CorpusMismatchError):
            corpus_manifest([self.a, self.a])

    def test_strict_success_and_legacy_lexical_contract(self):
        result = self.hybrid.search("SQL injection")
        self.assertEqual(result["corpus_consistency"], "verified")
        self.assertEqual(result["hits"][0]["record"]["identifier"], "CWE-89")
        self.assertNotIn("corpus_manifest", self.lexical.search("SQL"))
        result = self.lexical.search_with_manifest("SQL", source_id="cwe")
        self.assertEqual(result["corpus_manifest"], corpus_manifest([self.a, self.b]))

    def test_changed_nonmatching_record_rejected_before_embedding(self):
        self.store.replace_source("cwe", [self.a.model_copy(update={"title": "Different title"}), self.b])
        before = self.encoder.calls
        with self.assertRaises(CorpusMismatchError):
            self.hybrid.search("SQL injection", source_id="cwe")
        self.assertEqual(self.encoder.calls, before)
        self.assertEqual(self.hybrid.search("mobile", source_id="owasp")["corpus_consistency"], "verified")

    def test_added_and_removed_records_rejected_even_without_lexical_hits(self):
        for rows in ([self.b], [self.a, self.b, record("CWE-20")]):
            self.store.replace_source("cwe", rows)
            with self.assertRaises(CorpusMismatchError):
                self.hybrid.search("nonexistent")

    def test_legacy_opt_out_and_unavailable_service(self):
        self.store.replace_source("cwe", [self.b])
        legacy = HybridReferenceSearch(self.lexical, self.semantic, strict=False)
        self.assertEqual(legacy.search("SQL")["corpus_consistency"], "candidate_only")
        service = ReferenceReadService(self.store, hybrid=self.hybrid)
        with self.assertRaises(SearchUnavailable):
            service.search("SQL", mode="hybrid")

    def test_manifest_and_hits_share_read_snapshot_during_refresh(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("PRAGMA journal_mode=WAL")
        with patch("security_knowledge_core.search.read_manifest", side_effect=self._replace_during_manifest):
            result = self.hybrid.search("SQL", source_id="cwe")
        self.assertEqual(result["corpus_consistency"], "verified")
        self.assertEqual(result["hits"][0]["record"]["identifier"], "CWE-89")
        with self.assertRaises(CorpusMismatchError):
            self.hybrid.search("SQL", source_id="cwe")

    def _replace_during_manifest(self, db, source_id=None):
        manifest = read_manifest(db, source_id)
        self.store.replace_source("cwe", [self.a])
        return manifest

    def test_unsupported_adapter_fails_closed(self):
        class LegacyAdapter:
            def search(self, *args, **kwargs):
                raise AssertionError("must not search without manifest capability")
        with self.assertRaises(CorpusMismatchError):
            HybridReferenceSearch(LegacyAdapter(), self.semantic).search("SQL")
