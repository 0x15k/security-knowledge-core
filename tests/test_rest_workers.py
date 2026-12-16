from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection
import json
from threading import Event, Lock, Thread
import unittest

from security_knowledge_core.registry import build_registry
from security_knowledge_core.transport import ReferenceReadService, make_http_server


class Search:
    def __init__(self):
        self.active = self.peak = 0
        self.lock = Lock()
        self.parallel = Event()
        self.release = Event()

    def search(self, query, *, source_id=None, limit=20):
        with self.lock:
            self.active += 1
            self.peak = max(self.peak, self.active)
            if self.active >= 2:
                self.parallel.set()
        try:
            if not self.release.wait(timeout=4):
                raise RuntimeError("test workers were not released")
            return {"query": query}
        finally:
            with self.lock:
                self.active -= 1


class RestWorkerTests(unittest.TestCase):
    def test_two_workers_are_parallel_and_cap_peak_at_two(self):
        index = Search()
        service = ReferenceReadService(build_registry(), lexical=index)
        with make_http_server(service, port=0, max_workers=2) as server:
            worker = Thread(target=server.serve_forever, daemon=True)
            worker.start()

            def request(i):
                with closing(HTTPConnection("127.0.0.1", server.server_port, timeout=6)) as client:
                    client.request("GET", f"/v1/search?q=sample{i}")
                    response = client.getresponse()
                    return response.status, json.loads(response.read())

            try:
                with ThreadPoolExecutor(max_workers=4) as pool:
                    futures = [pool.submit(request, i) for i in range(4)]
                    try:
                        self.assertTrue(index.parallel.wait(timeout=3))
                    finally:
                        index.release.set()
                    for i, item in enumerate(futures):
                        self.assertEqual(item.result(), (200, {"query": f"sample{i}"}))
            finally:
                server.shutdown()
                worker.join(timeout=6)
        self.assertEqual(index.peak, 2)
        self.assertEqual(index.active, 0)

    def test_invalid_worker_bounds_are_rejected(self):
        service = ReferenceReadService(build_registry())
        for value in (0, 9, True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                make_http_server(service, port=0, max_workers=value)
