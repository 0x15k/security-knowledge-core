import asyncio
from contextlib import closing
from http.client import HTTPConnection
import importlib.util
import json
import threading
import unittest

from security_knowledge_core.registry import build_registry
from security_knowledge_core.transport import ReferenceReadService, make_http_server, make_mcp_server


class FixtureSearch:
    def search(self, query, *, source_id=None, limit=20):
        return {"schema_version": "fixture/v1", "query": query, "source": source_id, "limit": limit,
                "hits": []}


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.service = ReferenceReadService(build_registry(), lexical=FixtureSearch())

    def test_http_read_routes_and_validation(self):
        with make_http_server(self.service, port=0) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                with closing(HTTPConnection("127.0.0.1", server.server_port, timeout=5)) as client:
                    cases = [
                        ("GET", "/v1/references/CWE-79", 200),
                        ("GET", "/v1/search?q=input+validation&source=cwe&limit=3", 200),
                        ("GET", "/v1/search?q=test&mode=semantic", 503),
                        ("GET", "/v1/search?q=test&limit=101", 400),
                        ("GET", "/v1/search?q=test&q=other", 400),
                        ("POST", "/v1/search?q=test", 405),
                        ("GET", "/v1/unknown", 404),
                    ]
                    for method, path, expected in cases:
                        with self.subTest(path=path):
                            client.request(method, path)
                            reply = client.getresponse()
                            self.assertEqual(reply.status, expected)
                            self.assertEqual(reply.getheader("Cache-Control"), "no-store")
                            payload = json.loads(reply.read())
                            if path == cases[0][1]:
                                self.assertEqual(payload, self.service.lookup("CWE-79"))
                            if path == cases[1][1]:
                                self.assertEqual(payload, self.service.search("input validation",
                                                                             source_id="cwe", limit=3))
                    for headers in ({"Host": "example.test"}, {"Origin": "https://example.test"}):
                        client.request("GET", "/v1/references/CWE-79", headers=headers)
                        reply = client.getresponse()
                        self.assertEqual(reply.status, 403)
                        reply.read()
            finally:
                server.shutdown()
                worker.join(timeout=5)

    @unittest.skipUnless(importlib.util.find_spec("mcp"), "optional MCP dependency not installed")
    def test_mcp_tools_use_the_same_read_service(self):
        from mcp.shared.memory import create_connected_server_and_client_session

        async def check():
            server = make_mcp_server(self.service)
            async with create_connected_server_and_client_session(server._mcp_server) as client:
                tools = (await client.list_tools()).tools
                self.assertEqual({tool.name for tool in tools}, {"lookup_reference", "search_references"})
                self.assertTrue(all(tool.annotations.readOnlyHint for tool in tools))
                lookup = await client.call_tool("lookup_reference", {"identifier": "CWE-79"})
                self.assertFalse(lookup.isError)
                self.assertEqual(lookup.structuredContent, self.service.lookup("CWE-79"))
                search = await client.call_tool("search_references", {"query": "input validation",
                                                                    "source_id": "cwe", "limit": 3})
                self.assertFalse(search.isError)
                self.assertEqual(search.structuredContent, self.service.search("input validation",
                                                                              source_id="cwe", limit=3))
                missing = await client.call_tool("search_references", {"query": "p", "mode": "semantic"})
                self.assertTrue(missing.isError)
        asyncio.run(check())
