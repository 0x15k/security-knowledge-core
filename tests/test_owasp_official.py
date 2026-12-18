"""Regression gates for the independent official OWASP MAS projection."""
import json
from importlib.resources import files
from pathlib import Path
import shutil
import tempfile
import unittest

from security_knowledge_core.owasp import load_records
from security_knowledge_core.refresh_owasp import refresh_owasp
from security_knowledge_core.ingest import owasp_records
from security_knowledge_core.graph import SQLiteGraphStore
from security_knowledge_core.contracts import ReferenceQuery


class OfficialOwaspTests(unittest.TestCase):
    def setUp(self):
        self.path = files("security_knowledge_core").joinpath("data", "owasp_mas.json")
        self.data = json.loads(self.path.read_bytes())

    def test_bundled_projection_uses_official_compatible_revisions(self):
        self.assertEqual(self.data["schema"], "owasp-mas-public/v2")
        self.assertNotIn("source_graph", self.data["meta"])
        self.assertEqual(len(self.data["nodes"]), 630)
        self.assertEqual(len(self.data["edges"]), 905)
        self.assertEqual(self.data["nodes"]["MASWE-0069"]["title"],
                         "Usage of Non-Privacy-Preserving Functionality")
        self.assertNotIn("MASWE-0119", self.data["nodes"])
        edges = {(item["from"], item["to"], item["rel"]) for item in self.data["edges"]}
        self.assertIn(("MASTG-TEST-0250", "MASWE-0034", "evaluates"), edges)
        self.assertIn(("MASTG-TEST-0017", "MASVS-AUTH-2", "maps_to_control"), edges)
        self.assertIn(("MASWE-0069", "MASVS-PRIVACY-2", "maps_to_control"), edges)
        self.assertFalse(any(source.startswith("MASTG-TEST-0250") and target == "MASWE-0069"
                             for source, target, _ in edges))
        for repo, source in self.data["meta"]["sources"].items():
            with self.subTest(repo=repo):
                self.assertEqual(source["repo"], "https://github.com/OWASP/" + repo)
                self.assertEqual(len(source["ref"]), 40)
                self.assertEqual(len(source["archive_sha256"]), 64)
                self.assertRegex(source["committed_at"], r"^\d{4}-\d{2}-\d{2}T")
                self.assertEqual(source["archive_uri"],
                                 f"https://codeload.github.com/OWASP/{repo}/zip/{source['ref']}")
                self.assertEqual(source["license"]["name"], "CC BY-SA 4.0")
        for identifier, node in self.data["nodes"].items():
            repo = node["source"].split("/", 1)[1]
            self.assertTrue(node["url"].startswith(
                f"https://github.com/OWASP/{repo}/blob/{self.data['meta']['sources'][repo]['ref']}/"), identifier)
        self.assertEqual(len(load_records(self.path)), 630)

    def test_graph_preserves_directional_assertion_provenance(self):
        with tempfile.TemporaryDirectory() as directory:
            graph = SQLiteGraphStore(Path(directory) / "knowledge.db")
            self.assertEqual(graph.replace_source("owasp", owasp_records(self.path)), 630)
            assertions = graph.neighbors(ReferenceQuery(identifier="MASWE-0069"))["assertions"]
            matches = [edge for edge in assertions if edge["from"] == "MASWE-0069"
                       and edge["to"] == "MASVS-PRIVACY-2"
                       and edge["relation"] == "maps_to_control"]
            self.assertEqual(len(matches), 1)
            self.assertEqual(matches[0]["asserted_by"], "MASWE-0069")
            self.assertEqual(matches[0]["source"]["name"], "OWASP/maswe")

    def test_refresh_checks_revisions_without_redownloading_unchanged_archives(self):
        sources = self.data["meta"]["sources"]
        requested = []

        def fetch(url, limit, accept):
            requested.append(url)
            self.assertIn("api.github.com/repos/OWASP/", url)
            repo = url.split("/OWASP/", 1)[1].split("/", 1)[0]
            if url.endswith("/releases/latest"):
                payload = {"tag_name": sources[repo]["version"]}
            else:
                payload = {"sha": sources[repo]["ref"],
                           "commit": {"committer": {"date": "2026-12-17T00:00:00Z"}}}
            return json.dumps(payload).encode()

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "owasp.json"
            shutil.copyfile(self.path, output)
            report = refresh_owasp(output, fetch=fetch)
            self.assertEqual(report["status"], "unchanged")
            self.assertEqual(report["entries"], 630)
            self.assertEqual(len(requested), 5)
