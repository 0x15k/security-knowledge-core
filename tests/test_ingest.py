import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock
from zipfile import ZipFile

from security_knowledge_core.contracts import ReferenceQuery
from security_knowledge_core.graph import SQLiteGraphStore
from security_knowledge_core.ingest import ingest, main
from security_knowledge_core.registry import ReferenceConfig
from test_capec import XML
from test_attack import technique


class IngestTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.cwe, self.owasp = root / "cwe.json", root / "owasp.json"
        capec, attack = root / "capec.zip", root / "attack.json"
        self.cwe.write_text(json.dumps({"schema": "cwe-name-snapshot/v1", "names": {"79": "Fixture"},
            "source": {"uri": "https://cwe.mitre.org/", "revision": "fixture", "snapshot_at": "2026-01-01",
                       "sha256": "a" * 64, "copyright": "fixture", "terms": "fixture"}}))
        self.owasp.write_text(json.dumps({"schema": "owasp-mas-public/v1", "meta": {"generated_at": "2026-01-01",
            "sources": {"maswe": {"repo": "https://github.com/OWASP/maswe", "ref": "fixture"}}},
            "nodes": {"MASWE-0001": {"kind": "maswe", "source": "OWASP/maswe", "cwe": [79]}}, "edges": []}))
        with ZipFile(capec, "w") as archive:
            archive.writestr("catalog.xml", XML)
        attack.write_text(json.dumps({"type": "bundle", "objects": [technique("T1059", "a")]}))
        self.config = ReferenceConfig(cwe_snapshot=self.cwe, owasp_snapshot=self.owasp,
                                      capec_archive=capec, attack_bundle=attack)
        self.db = root / "graph.db"
        self.store = SQLiteGraphStore(self.db)

    def test_all_four_loaders_and_cross_source_links(self):
        result = ingest(self.store, self.config)
        self.assertEqual(result["status"], "ok")
        self.assertEqual({row["source_id"]: row["records"] for row in result["results"]},
                         {"attack": 1, "capec": 2, "cwe": 1, "owasp": 1})
        self.assertEqual(self.store.lookup(ReferenceQuery(identifier="CWE-79")).record.source.revision, "fixture")
        edges = self.store.neighbors(ReferenceQuery(identifier="CWE-79"))["assertions"]
        self.assertEqual({edge["source_id"] for edge in edges}, {"owasp", "capec"})

    def test_bad_source_retains_previous_and_others_succeed(self):
        ingest(self.store, self.config)
        self.owasp.write_text("invalid")
        result = ingest(self.store, self.config, ["owasp", "cwe"])
        self.assertEqual(result["status"], "partial")
        self.assertEqual(self.store.lookup(ReferenceQuery(identifier="MASWE-0001")).status, "found")
        self.assertEqual(ingest(self.store, self.config, ["owasp"])["status"], "failed")

    def test_selection_validated_before_store_calls(self):
        store = Mock()
        for sources in ([], ["cwe", "unknown"], ["attack"]):
            with self.assertRaises(ValueError):
                ingest(store, ReferenceConfig(), sources)
        store.replace_source.assert_not_called()

    def test_cli_exit_and_result(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = main(["--db", str(self.db), "--source", "cwe", "--cwe-snapshot", str(self.cwe)])
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(output.getvalue())["results"][0]["records"], 1)

    def test_semantic_and_lexical_share_opt_in_catalog_projection(self):
        from security_knowledge_core.search import SQLiteReferenceSearch
        from security_knowledge_core.semantic import HybridReferenceSearch, SemanticReferenceSearch

        class FixtureEncoder:
            model_id = "fixture:taxonomy-v1"
            dimensions = 2

            def embed(self, texts):
                return [(1.0, 1.0)] * len(texts)

        ingest(self.store, self.config)
        semantic = SemanticReferenceSearch.from_config(FixtureEncoder(), self.config)
        hybrid = HybridReferenceSearch(SQLiteReferenceSearch(self.db), semantic)
        for source, identifier in (("attack", "ATTACK-T1059"), ("capec", "CAPEC-1")):
            with self.subTest(source=source):
                result = hybrid.search(identifier, source_id=source)
                hit = result["hits"][0]
                self.assertEqual(hit["record"]["identifier"], identifier)
                self.assertEqual((hit["lexical_rank"], hit["semantic_rank"]), (1, 1))
                self.assertEqual(result["lexical_snapshot_mismatches"], 0)
        selected = SemanticReferenceSearch.from_config(FixtureEncoder(), self.config, sources=("capec",))
        self.assertEqual(selected.sources("owasp"), {})
        with self.assertRaises(ValueError):
            SemanticReferenceSearch.from_config(FixtureEncoder(), ReferenceConfig(), sources=("attack",))
