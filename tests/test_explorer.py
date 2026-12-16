from contextlib import closing
from http.client import HTTPConnection
import json
from pathlib import Path
import tempfile
import threading
import unittest

from security_knowledge_core.contracts import KnowledgeRecord, KnowledgeRelation, KnowledgeSource
from security_knowledge_core.explorer import Explorer
from security_knowledge_core.graph import SQLiteGraphReader, SQLiteGraphStore
from security_knowledge_core.transport import build_read_service, make_http_server


class ExplorerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "graph.db"
        store = SQLiteGraphStore(self.path)
        src = KnowledgeSource(name="fixture", revision="1")
        def record(i, *links):
            return KnowledgeRecord(identifier=f"CWE-{i}", kind="weakness", scope="public_reference",
                                   title=f"Record {i}", source=src, relationships=links)
        link = KnowledgeRelation(source_id="CWE-1", target_id="CWE-2", relation="related")
        unresolved = KnowledgeRelation(source_id="CWE-1", target_id="CWE-999", relation="related")
        store.replace_source("cwe", [record(1, link, unresolved), record(2, link), record(3)])
        self.explorer = Explorer(SQLiteGraphReader(self.path))

    def test_bounded_coherent_view_preserves_assertions(self):
        data = self.explorer.graph(center="cwe-1", limit=2)
        self.assertEqual([n["id"] for n in data["nodes"]], ["CWE-1", "CWE-2"])
        self.assertEqual({e["asserted_by"] for e in data["edges"]}, {"CWE-1", "CWE-2"})
        self.assertTrue(all(e["source"]["revision"] == "1" for e in data["edges"]))
        self.assertFalse(data["truncated"])
        self.assertTrue(self.explorer.graph(center="CWE-1", limit=1)["truncated"])
        self.assertEqual(self.explorer.graph(center="CWE-999")["status"], "not_found")
        self.assertEqual(len(self.explorer.graph(limit=1)["nodes"]), 1)
        for limit in (0, 121, True):
            with self.assertRaises(ValueError):
                self.explorer.graph(limit=limit)

    def test_depth_limits_and_family_inventory(self):
        data = self.explorer.graph(center="CWE-1", depth=0)
        self.assertEqual([n["id"] for n in data["nodes"]], ["CWE-1"])
        self.assertTrue(data["truncated"])
        self.assertEqual(data["edges"], [])
        self.assertEqual(self.explorer.graph(center="CWE-1", depth=1)["truncated"], False)
        store = SQLiteGraphStore(self.path)
        src = KnowledgeSource(name="fixture OWASP", revision="1")
        store.replace_source("owasp", [
            KnowledgeRecord(identifier="MASWE-1", scope="public_reference", kind="weakness", source=src),
            KnowledgeRecord(identifier="MASVS-1", scope="public_reference", kind="control", source=src),
        ])
        overview = self.explorer.graph(limit=3)
        self.assertEqual({n["id"].split("-")[0] for n in overview["nodes"]}, {"CWE","MASWE","MASVS"})
        self.assertEqual(overview["inventory"], {"CWE":3,"MASVS":1,"MASWE":1})
        summary=overview["catalog_summary"]
        self.assertEqual(sum(n["count"] for n in summary["nodes"]),5)
        self.assertEqual(next(n for n in summary["nodes"] if n["id"]=="CWE")["internal"],2)
        self.assertNotIn("catalog_summary", self.explorer.graph(family="CWE"))
        filtered = self.explorer.graph(family="MASWE")
        self.assertEqual([n["id"] for n in filtered["nodes"]], ["MASWE-1"])
        self.assertEqual(filtered["inventory"], overview["inventory"])
        self.assertEqual(self.explorer.graph(family="CAPEC")["nodes"], [])
        for params in ({"depth":1}, {"center":"CWE-1","depth":7}, {"center":"CWE-1","depth":True},
                       {"center":"CWE-1","family":"CWE"}, {"family":"invalid"}):
            with self.assertRaises(ValueError):
                self.explorer.graph(**params)

    def test_opt_in_assets_routes_and_read_only(self):
        before = self.path.read_bytes()
        for enabled in (False, True):
            with make_http_server(build_read_service(self.path), port=0,
                                  explorer=self.explorer if enabled else None) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    with closing(HTTPConnection("127.0.0.1", server.server_port, timeout=5)) as c:
                        def request(path, code, method="GET", headers=None):
                            c.request(method, path, headers=headers or {})
                            response = c.getresponse()
                            self.assertEqual(response.status, code, path)
                            self.assertEqual(response.getheader("X-Content-Type-Options"), "nosniff")
                            return response, response.read()
                        for path in ("/", "/explorer.js", "/explorer_graph.js", "/explorer.css"):
                            response, body = request(path, 200 if enabled else 404)
                            if enabled:
                                self.assertIn("default-src 'none'", response.getheader("Content-Security-Policy"))
                                self.assertTrue(body)
                        _, body = request("/v1/explorer/graph?center=CWE-1&limit=2", 200 if enabled else 404)
                        _, capabilities = request("/v1/explorer/capabilities", 200 if enabled else 404)
                        if enabled:
                            self.assertEqual(json.loads(capabilities)["search_modes"], ["lexical"])
                            self.assertIs(json.loads(capabilities)["gpu_renderer"], True)
                            origin = f"http://127.0.0.1:{server.server_port}"
                            request("/explorer_gpu.js", 200, headers={"Origin": origin})
                            request("/explorer_gpu.js", 403, headers={"Origin": "https://external.example"})
                            request("/v1/explorer/graph", 403, headers={"Origin": origin})
                            self.assertEqual(json.loads(body), self.explorer.graph(center="CWE-1", limit=2))
                            request("/v1/explorer/graph?center=CWE-999", 404)
                            request("/v1/explorer/graph?limit=121", 400)
                            request("/v1/explorer/graph?center=CWE-1&center=CWE-2", 400)
                            request("/v1/explorer/graph?extra=x", 400)
                            _, depth = request("/v1/explorer/graph?center=CWE-1&depth=0", 200)
                            self.assertEqual(len(json.loads(depth)["nodes"]), 1)
                            request("/v1/explorer/graph?center=CWE-1&depth=7", 400)
                            request("/v1/explorer/graph?depth=1", 400)
                            request("/v1/explorer/graph?family=CWE", 200)
                            request("/v1/explorer/graph?family=INVALID", 400)
                        request("/v1/explorer/graph", 405, method="POST")
                        request("/", 403, headers={"Host":"external.example"})
                        request("/", 403, headers={"Origin":"https://external.example"})
                        request("/../pyproject.toml", 404)
                finally:
                    server.shutdown()
                    thread.join(timeout=5)
        self.assertEqual(self.path.read_bytes(), before)

    def test_budget_applies_to_graph(self):
        service = build_read_service(self.path)
        service._max_response_bytes = 16
        with make_http_server(service, port=0, explorer=self.explorer) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with closing(HTTPConnection("127.0.0.1", server.server_port, timeout=5)) as c:
                    c.request("GET", "/v1/explorer/graph")
                    r=c.getresponse()
                    self.assertEqual(r.status,503)
                    self.assertEqual(json.loads(r.read()), {"error":"response_budget_exceeded"})
            finally:
                server.shutdown()
                thread.join(timeout=5)
