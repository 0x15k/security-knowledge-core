"""Local REST load and MCP stdio acceptance over the same real-model graph."""
import argparse
import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection
import json
from math import ceil
from pathlib import Path
import platform
import sqlite3
from statistics import median
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from time import perf_counter
from urllib.parse import urlencode

from security_knowledge_core.benchmark import LocalBgeEncoder
from security_knowledge_core.embedding_cache import SQLiteEmbeddingCache
from security_knowledge_core.graph import SQLiteGraphStore
from security_knowledge_core.ingest import ingest
from security_knowledge_core.registry import ReferenceConfig
from security_knowledge_core.transport import build_read_service, make_http_server, make_mcp_server

_CASES = ("input validation", "authorization policy", "secure communication", "memory limits")


def _service(db, vectors, model_dir):
    model = LocalBgeEncoder(model_dir)
    return build_read_service(db, embedding_provider=model, embedding_cache=SQLiteEmbeddingCache(vectors))


def _rest(service, clients, requests, workers):
    expected = {q: service.search(q, mode="hybrid", limit=5) for q in _CASES}
    def scenario(number):
        q = _CASES[number % len(_CASES)]
        with closing(HTTPConnection("127.0.0.1", server.server_port, timeout=15)) as client:
            start = perf_counter()
            client.request("GET", "/v1/search?" + urlencode({"q": q, "mode": "hybrid", "limit": 5}))
            reply = client.getresponse()
            data = json.loads(reply.read())
            elapsed = (perf_counter() - start) * 1_000
            if reply.status != 200 or data != expected[q] or not data["hits"]:
                raise RuntimeError("REST result differs from the SDK")
        return elapsed

    with make_http_server(service, port=0, max_workers=workers) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        start = perf_counter()
        try:
            with ThreadPoolExecutor(max_workers=clients) as pool:
                times = sorted(pool.map(scenario, range(requests)))
            seconds = perf_counter() - start
        finally:
            server.shutdown()
            worker.join(timeout=5)
    return {"clients": clients, "workers": workers, "requests": requests, "requests_per_second": round(requests / seconds, 2), "duration_seconds": round(seconds, 3),
            "p50_ms": round(median(times), 3), "p95_ms": round(times[ceil(.95 * len(times)) - 1], 3)}


async def _mcp(service, model, db, vectors):
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    args = [str(Path(__file__).resolve()), "--model-dir", str(model), "--serve-mcp",
            "--db", str(db), "--vectors", str(vectors)]
    count = 0
    async with stdio_client(StdioServerParameters(command=sys.executable, args=args)) as (reader, writer):
        async with ClientSession(reader, writer) as session:
            await session.initialize()
            for query in _CASES:
                for mode in ("lexical", "semantic", "hybrid"):
                    expected = service.search(query, mode=mode, limit=5)
                    reply = await session.call_tool("search_references",
                                                    {"query": query, "mode": mode, "limit": 5})
                    if reply.isError or reply.structuredContent != expected:
                        raise RuntimeError("MCP result differs from the SDK")
                    count += 1
    return {"stdio_searches_matching_sdk": count}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model-dir", type=Path, required=True)
    parser.add_argument("--workers", type=int, choices=range(1, 9), default=1)
    parser.add_argument("--clients", type=int, choices=range(1, 9), default=4)
    parser.add_argument("--requests", type=int, default=48, help="4–5000 local REST requests")
    parser.add_argument("--serve-mcp", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--db", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--vectors", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not 4 <= args.requests <= 5000:
        parser.error("requests must be 4–5000")
    if args.serve_mcp:
        make_mcp_server(_service(args.db, args.vectors, args.model_dir)).run(transport="stdio")
        return
    with TemporaryDirectory() as root:
        db, vectors = Path(root)/"graph.db", Path(root)/"vectors.db"
        imported = ingest(SQLiteGraphStore(db), ReferenceConfig())
        if imported["status"] != "ok":
            raise RuntimeError("could not ingest the bundled catalog")
        service = _service(db, vectors, args.model_dir)
        result = {"rest": _rest(service, args.clients, args.requests, args.workers),
                  "mcp": asyncio.run(asyncio.wait_for(_mcp(service, args.model_dir, db, vectors), timeout=90)),
                  "python": platform.python_version(), "sqlite": sqlite3.sqlite_version}
        print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
