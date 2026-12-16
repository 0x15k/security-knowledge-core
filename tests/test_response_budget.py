import asyncio
import importlib.util
import json
import threading
import unittest
from contextlib import closing
from http.client import HTTPConnection

from security_knowledge_core.registry import build_registry
from security_knowledge_core import transport


class Search:
    def search(self, query, *, source_id=None, limit=20):
        return {"text": "é" * limit}


class ResponseBudgetTests(unittest.TestCase):
    def setUp(self):
        self.service = transport.ReferenceReadService(
            build_registry(), lexical=Search(), max_response_bytes=65
        )

    def test_serialized_bytes_not_character_count_and_no_truncation(self):
        self.assertEqual(self.service.search("ok", limit=9), {"text": "é" * 9})
        with self.assertRaisesRegex(transport.SearchUnavailable, "response budget"):
            self.service.search("ok", limit=10)
        with self.assertRaisesRegex(transport.SearchUnavailable, "response budget"):
            self.service.lookup("CWE-79")

    def test_http_returns_small_explicit_error(self):
        with transport.make_http_server(self.service, port=0) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with closing(HTTPConnection("127.0.0.1", server.server_port, timeout=5)) as client:
                    client.request("GET", "/v1/search?q=sample")
                    reply = client.getresponse()
                    self.assertEqual(reply.status, 503)
                    self.assertEqual(json.loads(reply.read()), {"error": "response_budget_exceeded"})
            finally:
                server.shutdown()
                thread.join(timeout=5)

    @unittest.skipUnless(importlib.util.find_spec("mcp"), "optional MCP SDK missing")
    def test_mcp_returns_error_instead_of_partial_payload(self):
        from mcp.shared.memory import create_connected_server_and_client_session

        async def check():
            server = transport.make_mcp_server(self.service)
            async with create_connected_server_and_client_session(server._mcp_server) as client:
                reply = await client.call_tool("search_references", {"query": "sample"})
                self.assertTrue(reply.isError)
                self.assertIn("response budget", reply.content[0].text)

        asyncio.run(check())
