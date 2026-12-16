import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from security_knowledge_core.advisory_semantic import AdvisorySemanticSearch
from security_knowledge_core.cve import CveDirectoryProvider, record_path
from security_knowledge_core.embedding_cache import SQLiteEmbeddingCache
from test_semantic import ToyProvider

CVE = "CVE-2026-1234"
OSV = "GHSA-aaaa-bbbb-cccc"
PRIVATE = "excluded-sentinel-narrative"


class RecordingProvider(ToyProvider):
    def __init__(self):
        super().__init__()
        self.inputs = []

    def embed(self, texts):
        self.inputs.extend(texts)
        return super().embed(texts)


class AdvisorySemanticTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.native = CveDirectoryProvider(self.root / "cves", revision="fixture-v1")
        self.cve = record_path(self.native.root, CVE)
        self.cve.parent.mkdir(parents=True)
        self.osv = self.root / "osv.json"

    def save(self, state="PUBLISHED"):
        self.cve.write_text(json.dumps({"dataType": "CVE_RECORD", "dataVersion": "5.2",
            "cveMetadata": {"cveId": CVE, "state": state},
            "containers": {"cna": {"descriptions": [{"value": PRIVATE}],
                "affected": [{"vendor": "example", "product": "authorization-gateway"}]}}}))
        self.osv.write_text(json.dumps({"id": OSV, "aliases": [CVE], "details": PRIVATE,
            "summary": PRIVATE, "affected": [{"package": {"name": "authorization-service", "ecosystem": "PyPI"}}]}))

    def build(self, provider, **kwargs):
        return AdvisorySemanticSearch.from_snapshots(provider, cve=self.native, cve_ids=[CVE],
                                                      osv_files=[self.osv], **kwargs)

    def test_separate_sources_provenance_and_no_narrative(self):
        self.save()
        provider = RecordingProvider()
        index = self.build(provider)
        result = index.search("authorization")
        self.assertEqual(result["schema_version"], "knowledge-advisory-semantic-search/v1")
        self.assertEqual({hit["advisory"]["id"] for hit in result["hits"]}, {CVE, OSV})
        self.assertNotIn(PRIVATE, " ".join(provider.inputs))
        self.assertNotIn(PRIVATE, json.dumps(result))
        self.assertIn("authorization-service", " ".join(provider.inputs))
        metadata = index.search("authorization", source_id="osv")["hits"][0]["advisory"]
        self.assertEqual(metadata["source"]["sha256"], hashlib.sha256(self.osv.read_bytes()).hexdigest())
        self.assertEqual(self.native.lookup(CVE)["record"]["containers"]["cna"]["descriptions"][0]["value"], PRIVATE)

    def test_cache_reuse_and_rejected_or_invalid_input_fails_closed(self):
        self.save()
        cache = SQLiteEmbeddingCache(self.root / "vectors.db")
        self.build(RecordingProvider(), cache=cache)
        provider = RecordingProvider()
        self.build(provider, cache=cache)
        self.assertEqual(provider.calls, 0)
        self.save("REJECTED")
        with self.assertRaisesRegex(ValueError, "published CVE"):
            self.build(provider, cache=cache)
        self.osv.write_text('{"id": "invalid advisory id"}')
        with self.assertRaisesRegex(ValueError, "OSV identifier"):
            AdvisorySemanticSearch.from_snapshots(provider, osv_files=[self.osv])

    def test_new_osv_package_metadata_reencodes_only_changed_record(self):
        self.save()
        cache = SQLiteEmbeddingCache(self.root / "vectors.db")
        self.build(RecordingProvider(), cache=cache)
        data = json.loads(self.osv.read_text())
        data["affected"][0]["package"]["name"] = "renamed-package"
        self.osv.write_text(json.dumps(data))
        provider = RecordingProvider()
        index = self.build(provider, cache=cache)
        self.assertEqual(len(provider.inputs), 1)
        self.assertIn("renamed-package", provider.inputs[0])
        hit = index.search("renamed-package", source_id="osv")["hits"][0]
        self.assertIn("renamed-package", hit["advisory"]["package_terms"])

    def test_cve_preserves_multiword_product_metadata_without_using_description(self):
        self.save()
        raw = json.loads(self.cve.read_text())
        raw["containers"]["cna"]["affected"] = [{
            "vendor": "Apache Software Foundation",
            "product": "Apache Tomcat",
        }]
        self.cve.write_text(json.dumps(raw))
        provider = RecordingProvider()
        self.build(provider)
        self.assertTrue(any("Apache Tomcat" in text for text in provider.inputs))
        self.assertNotIn(PRIVATE, " ".join(provider.inputs))
