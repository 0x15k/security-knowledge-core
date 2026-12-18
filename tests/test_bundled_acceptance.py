"""Acceptance tests for the shipped reference data and SQLite FTS5 pipeline.

For wheel acceptance, copy this file outside the checkout and run
python -m unittest discover -s <directory> -p test_bundled_acceptance.py
using the interpreter where the wheel was installed.
"""
import tempfile
import unittest
from importlib.resources import files
from pathlib import Path

from security_knowledge_core.contracts import ReferenceQuery
from security_knowledge_core.ingest import ingest
from security_knowledge_core.graph import SQLiteGraphStore
from security_knowledge_core.registry import ReferenceConfig, build_registry
from security_knowledge_core.search import SQLiteReferenceSearch


class BundledAcceptanceTests(unittest.TestCase):
    def test_bundled_resources_are_present_and_nonempty(self):
        data = files("security_knowledge_core").joinpath("data")
        for name in ("cwe_names.json", "owasp_mas.json"):
            with self.subTest(resource=name):
                payload = data.joinpath(name).read_bytes()
                self.assertGreater(len(payload), 0)

    def test_bundled_lookup_to_index_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "references.db"
            report = ingest(SQLiteGraphStore(path), ReferenceConfig(), sources=("cwe", "owasp"))
            self.assertEqual(report["status"], "ok")
            self.assertEqual({row["source_id"] for row in report["results"]}, {"cwe", "owasp"})
            registry = build_registry()
            search = SQLiteReferenceSearch(path)
            for source, identifier in (("cwe", "CWE-79"), ("owasp", "MASWE-0069")):
                with self.subTest(source=source):
                    expected = registry.lookup(ReferenceQuery(identifier=identifier))
                    self.assertEqual(expected.status, "found")
                    result = search.search(identifier, source_id=source, limit=5)
                    records = [hit["record"] for hit in result["hits"]]
                    actual = next((record for record in records if record["identifier"] == identifier), None)
                    self.assertIsNotNone(actual)
                    canonical = expected.record.model_dump(mode="json")
                    for field in ("identifier", "title", "scope", "source"):
                        self.assertEqual(actual[field], canonical[field])
                    for relation in canonical["relationships"]:
                        self.assertIn(relation, actual["relationships"])
