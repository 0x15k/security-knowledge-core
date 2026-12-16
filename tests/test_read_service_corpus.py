import json
import tempfile
import threading
import unittest
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

from security_knowledge_core.graph import SQLiteGraphStore
from security_knowledge_core.transport import SearchUnavailable, build_read_service, make_http_server
from test_graph import record


class ReadServiceCorpusTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "graph.db"

    def test_explicit_database_lookup_and_search_share_records(self):
        store = SQLiteGraphStore(self.path)
        store.replace_source("cwe", [record("CWE-79").model_copy(update={"title": "Custom snapshot"})])
        store.replace_source("capec", [record("CAPEC-1").model_copy(update={"title": "Custom pattern"})])
        before = self.path.read_bytes()
        with patch("security_knowledge_core.transport.build_registry", side_effect=AssertionError("unexpected fallback")):
            service = build_read_service(self.path)
            for identifier, query in (("CWE-79", "snapshot"), ("CAPEC-1", "pattern")):
                self.assertEqual(service.lookup(identifier)["record"], service.search(query)["hits"][0]["record"])
            self.assertEqual(service.lookup("CWE-89")["status"], "not_found")
            self.assertEqual(service.lookup("MASWE-0001")["status"], "source_unavailable")
        self.assertEqual(self.path.read_bytes(), before)
        store.replace_source("cwe", [record("CWE-89").model_copy(update={"title": "Updated snapshot"})])
        self.assertEqual(service.lookup("CWE-79")["status"], "not_found")
        self.assertEqual(service.lookup("CWE-89")["record"], service.search("snapshot")["hits"][0]["record"])

    def test_missing_database_never_created_or_falls_back(self):
        service = build_read_service(self.path)
        for operation in (lambda: service.lookup("CWE-79"), lambda: service.search("validation")):
            with self.assertRaises(SearchUnavailable):
                operation()
        self.assertFalse(self.path.exists())

    def test_http_reports_missing_database_consistently(self):
        service = build_read_service(self.path)
        with make_http_server(service, port=0) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                with closing(HTTPConnection("127.0.0.1", server.server_port, timeout=5)) as client:
                    for route in ("/v1/references/CWE-79", "/v1/search?q=validation"):
                        client.request("GET", route)
                        response = client.getresponse()
                        self.assertEqual(response.status, 503)
                        self.assertEqual(json.loads(response.read()), {"error": "source_unavailable"})
            finally:
                server.shutdown()
                worker.join(timeout=5)
        self.assertFalse(self.path.exists())

    def test_no_database_retains_bundled_lookup_configuration(self):
        with patch("security_knowledge_core.transport.build_registry") as registry:
            service = build_read_service()
            registry.assert_called_once_with()
            self.assertIs(service._registry, registry.return_value)
            with self.assertRaises(SearchUnavailable):
                service.search("validation")
