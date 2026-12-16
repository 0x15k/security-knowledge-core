import json
from pathlib import Path
import tempfile
import unittest

from security_knowledge_core.contracts import ReferenceQuery
from security_knowledge_core.owasp import OwaspProvider


class OwaspTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "mas.json"
        self.data = {"schema": "owasp-mas-public/v1", "meta": {"generated_at": "2026-01-01",
            "sources": {"maswe": {"repo": "https://github.com/OWASP/maswe", "ref": "fixture"},
                        "mastg": {"repo": "https://github.com/OWASP/mastg", "ref": "fixture"}}},
            "nodes": {"MASWE-0001": {"kind": "maswe", "source": "OWASP/maswe", "cwe": [79], "title": "Fixture"},
                      "MASTG-TEST-0001": {"kind": "test", "source": "OWASP/mastg"}},
            "edges": [{"from": "MASTG-TEST-0001", "to": "MASWE-0001", "rel": "evaluates"}]}

    def provider(self):
        self.path.write_text(json.dumps(self.data))
        return OwaspProvider(self.path)

    def test_public_reference_and_relationship(self):
        provider = self.provider()
        result = provider.lookup(ReferenceQuery(identifier="MASWE-0001"))
        self.assertEqual(result.record.cwe_ids, ("CWE-79",))
        self.assertEqual(result.record.source.revision, "fixture")
        self.assertEqual(result.record.relationships[0].source_id, "MASTG-TEST-0001")
        self.assertEqual(provider.lookup(ReferenceQuery(identifier="MASWE-9999")).status, "not_found")

    def test_product_edges_rejected(self):
        self.data["edges"].append({"from": "MASWE-0001", "to": "VULN-0001", "rel": "has_vuln"})
        self.assertEqual(self.provider().lookup(ReferenceQuery(identifier="MASWE-0001")).status, "source_unavailable")

    def test_product_nodes_rejected(self):
        self.data["nodes"]["VULN-0001"] = {"kind": "vuln", "source": "MASVS-Tool"}
        self.assertEqual(self.provider().lookup(ReferenceQuery(identifier="MASWE-0001")).status, "source_unavailable")

    def test_missing_snapshot(self):
        self.assertEqual(OwaspProvider(self.path).lookup(ReferenceQuery(identifier="MASWE-0001")).status, "source_unavailable")
