"""Public OWASP MAS front-matter facts and MITRE CWE Common-Name terms."""
import io
import json
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

from security_knowledge_core.contracts import ReferenceQuery
from security_knowledge_core.cwe import CweSnapshotProvider, load_snapshot, validate_snapshot
from security_knowledge_core.ingest import cwe_records
from security_knowledge_core.owasp import OwaspProvider, load_projection
from security_knowledge_core.sync_cwe import build_snapshot

CWE_XML = (
    '<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-7" Name="CWE" Version="9.9" Date="2026-01-01">'
    "<Weaknesses>"
    '<Weakness ID="78" Name="Improper Neutralization of Special Elements used in an OS Command">'
    "<Alternate_Terms><Alternate_Term><Term>Shell injection</Term></Alternate_Term>"
    "<Alternate_Term><Term>OS Command Injection</Term><Role>Common-Name</Role></Alternate_Term>"
    "</Alternate_Terms></Weakness>"
    '<Weakness ID="79" Name="Fixture without alias"/>'
    "</Weaknesses></Weakness_Catalog>"
)


class BundledMasFactsTests(unittest.TestCase):
    def test_bundled_projection_carries_profiles_types_and_aliases(self):
        graph = load_projection()
        tests = [node for node in graph["nodes"].values() if node["kind"] == "test"]
        self.assertTrue(tests and all(node.get("generation") in {"v2", "v1-deprecated"} for node in tests))
        self.assertTrue(any(node.get("types") for node in tests))
        self.assertTrue(any(node.get("profiles") for node in tests))
        weaknesses = [node for node in graph["nodes"].values() if node["kind"] == "maswe"]
        self.assertTrue(all(node.get("alias") for node in weaknesses))
        self.assertTrue(any(node.get("profiles") for node in weaknesses))
        self.assertNotIn("vuln", {node["kind"] for node in graph["nodes"].values()})

    def test_records_expose_the_facts_through_the_reference_contract(self):
        provider = OwaspProvider()
        test = provider.lookup(ReferenceQuery(identifier="MASTG-TEST-0326")).record
        self.assertEqual(test.generation, "v2")
        self.assertIn("static", test.test_types)
        self.assertEqual(test.profiles, ())
        legacy = provider.lookup(ReferenceQuery(identifier="MASTG-TEST-0001")).record
        self.assertEqual(legacy.profiles, ("L1", "L2"))
        weakness = provider.lookup(ReferenceQuery(identifier="MASWE-0005")).record
        self.assertEqual(weakness.alias, "data-in-logs")
        self.assertEqual(weakness.profiles, ("L1", "L2"))
        self.assertIn("CWE-532", weakness.cwe_ids)
        self.assertIsNotNone(weakness.source.archive_sha256)

    def test_bundled_cwe_common_names(self):
        data = load_snapshot()
        self.assertEqual(data["schema"], "cwe-name-snapshot/v2")
        record = CweSnapshotProvider().lookup(ReferenceQuery(identifier="CWE-22")).record
        self.assertEqual(record.common_name, "Path traversal")
        self.assertIsNone(CweSnapshotProvider().lookup(ReferenceQuery(identifier="CWE-1336")).record.common_name)
        by_id = {record.identifier: record for record in cwe_records(None)}
        self.assertEqual(by_id["CWE-22"].common_name, "Path traversal")


class ProjectionValidationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "mas.json"
        self.data = {"schema": "owasp-mas-public/v1", "meta": {"generated_at": "2026-01-01",
            "sources": {"mastg": {"repo": "https://github.com/OWASP/mastg", "ref": "fixture"}}},
            "nodes": {"MASTG-TEST-0001": {"kind": "test", "source": "OWASP/mastg", "types": ["static"],
                                          "profiles": ["L1"], "generation": "v2"}},
            "edges": []}

    def load(self):
        self.path.write_text(json.dumps(self.data))
        return load_projection(self.path)

    def test_valid_optional_fields(self):
        self.assertEqual(self.load()["nodes"]["MASTG-TEST-0001"]["types"], ["static"])

    def test_malformed_optional_fields_fail_closed(self):
        self.data["nodes"]["MASTG-TEST-0001"]["profiles"] = "L1"
        with self.assertRaises(ValueError):
            self.load()
        self.path.write_text(json.dumps(self.data))
        self.assertEqual(OwaspProvider(self.path).lookup(ReferenceQuery(identifier="MASTG-TEST-0001")).status,
                         "source_unavailable")

    def test_product_nodes_fail_closed(self):
        self.data["nodes"]["VULN-0001"] = {"kind": "vuln", "source": "product"}
        with self.assertRaises(ValueError):
            self.load()


class CweCommonNameTests(unittest.TestCase):
    def archive(self, directory):
        path = Path(directory) / "cwec.xml.zip"
        buffer = io.BytesIO()
        with ZipFile(buffer, "w") as bundle:
            bundle.writestr("cwec.xml", CWE_XML)
        path.write_bytes(buffer.getvalue())
        return path

    def test_builder_extracts_only_common_name_terms(self):
        with tempfile.TemporaryDirectory() as directory:
            snapshot = build_snapshot(self.archive(directory), source_uri="https://cwe.mitre.org/fixture.zip")
        self.assertEqual(snapshot["schema"], "cwe-name-snapshot/v2")
        self.assertEqual(snapshot["common_names"], {"78": "OS Command Injection"})
        validate_snapshot(snapshot)

    def test_common_name_for_unknown_cwe_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            snapshot = build_snapshot(self.archive(directory), source_uri="https://cwe.mitre.org/fixture.zip")
        snapshot["common_names"]["9999"] = "Orphan"
        with self.assertRaises(ValueError):
            validate_snapshot(snapshot)

    def test_v1_snapshot_still_accepted_without_common_names(self):
        data = dict(load_snapshot(), schema="cwe-name-snapshot/v1")
        data.pop("common_names")
        self.assertIs(validate_snapshot(data), data)
        data["common_names"] = {}
        with self.assertRaises(ValueError):
            validate_snapshot(data)


if __name__ == "__main__":
    unittest.main()
