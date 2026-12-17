"""Optional local read-only REST and MCP adapters for the same reference SDK."""
import argparse
from importlib.resources import files
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
from typing import Any
import re
import sqlite3
from socketserver import ThreadingMixIn
from threading import BoundedSemaphore
from urllib.parse import parse_qs, urlsplit

from .contracts import KnowledgeProvider, ReferenceQuery
from .corpus import CorpusMismatchError
from .embedding_cache import SQLiteEmbeddingCache
from .graph import SQLiteGraphReader
from .registry import NAMESPACES, build_registry
from .search import ReferenceSearch, SQLiteReferenceSearch
from .semantic import EmbeddingProvider, HybridReferenceSearch, SemanticReferenceSearch


MAX_REFERENCE_RESPONSE_BYTES = 1024 * 1024
_RESPONSE_JSON = json.JSONEncoder(ensure_ascii=True, allow_nan=False, separators=(",", ":"))


class SearchUnavailable(RuntimeError):
    pass


class ResponseBudgetExceeded(SearchUnavailable):
    pass


class ReferenceReadService:
    """Transport-neutral facade; every capability is injected at startup."""

    def __init__(self, registry: KnowledgeProvider, *, lexical: ReferenceSearch | None = None,
                 semantic: ReferenceSearch | None = None, hybrid: ReferenceSearch | None = None,
                 max_response_bytes: int = MAX_REFERENCE_RESPONSE_BYTES):
        if type(max_response_bytes) is not int or not 1 <= max_response_bytes <= MAX_REFERENCE_RESPONSE_BYTES:
            raise ValueError("invalid response byte budget")
        self._max_response_bytes = max_response_bytes
        self._registry = registry
        self._search = {"lexical": lexical, "semantic": semantic, "hybrid": hybrid}

    @property
    def search_modes(self) -> tuple[str, ...]:
        return tuple(mode for mode, index in self._search.items() if index is not None)

    def _bounded_payload(self, payload: dict) -> dict:
        size = 0
        try:
            for chunk in _RESPONSE_JSON.iterencode(payload):
                # ensure_ascii makes characters and encoded bytes equivalent.
                size += len(chunk)
                if size > self._max_response_bytes:
                    raise ResponseBudgetExceeded("reference response budget exceeded")
        except (TypeError, ValueError, RecursionError) as exc:
            raise SearchUnavailable("invalid reference response") from exc
        return payload

    def lookup(self, identifier: str) -> dict:
        query = ReferenceQuery(identifier=identifier)
        try:
            payload = self._registry.lookup(query).model_dump(mode="json")
        except (OSError, sqlite3.Error, CorpusMismatchError) as exc:
            raise SearchUnavailable("reference store unavailable") from exc
        return self._bounded_payload(payload)

    def search(self, query: str, *, mode: str = "lexical", source_id: str | None = None,
               limit: int = 20) -> dict:
        if mode not in self._search:
            raise ValueError("unknown search mode")
        if not isinstance(query, str) or not query.strip() or len(query) > 256:
            raise ValueError("invalid search query")
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("invalid search limit")
        if source_id is not None and source_id not in NAMESPACES.values():
            raise ValueError("unknown reference source")
        index = self._search[mode]
        if index is None:
            raise SearchUnavailable("requested search mode is not configured")
        try:
            payload = index.search(query, source_id=source_id, limit=limit)
        except (OSError, sqlite3.Error, CorpusMismatchError) as exc:
            raise SearchUnavailable("reference index unavailable") from exc
        return self._bounded_payload(payload)


class _LocalHTTPServer(HTTPServer):
    def get_request(self):
        sock, address = super().get_request()
        sock.settimeout(5)
        return sock, address


class _BoundedLocalHTTPServer(ThreadingMixIn, _LocalHTTPServer):
    request_queue_size = 16

    def __init__(self, address, handler, *, max_workers):
        self._worker_slots = BoundedSemaphore(max_workers)
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        # Backpressure: the accept loop waits rather than starting unbounded threads.
        self._worker_slots.acquire()
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._worker_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._worker_slots.release()


def make_http_server(service: ReferenceReadService, *, port: int = 8765,
                     max_workers: int = 1, explorer=None, generation_reader=None) -> HTTPServer:
    """Local read-only server; opt-in worker concurrency requires thread-safe providers."""
    if type(max_workers) is not int or not 1 <= max_workers <= 8:
        raise ValueError("REST workers must be between 1 and 8")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            # Requests can contain confidential search queries.
            pass

        def _reply(self, status, payload):
            data = _RESPONSE_JSON.encode(payload).encode("ascii")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(data)))
            if status == 405:
                self.send_header("Allow", "GET")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def _asset(self, name, mime):
            data = files("security_knowledge_core").joinpath("explorer_assets", name).read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            try:
                if len(self.path) > 2048 or not self.path.startswith("/") or self.path.startswith("//"):
                    raise ValueError("invalid request target")
                # Reject arbitrary browser Host and Origin headers even on loopback.
                authority = self.headers.get("Host", "")
                origin = self.headers.get("Origin")
                # ES module fetches carry Origin even when same-origin. Permit
                # exclusively the opt-in module's exact local origin, not APIs.
                same_origin_module = ((explorer is not None or generation_reader is not None)
                                      and self.path == "/explorer_gpu.js"
                                      and origin == f"http://{authority}")
                if (not re.fullmatch(r"(?:127\.0\.0\.1|localhost)(?::[0-9]{1,5})?", authority)
                        or (origin is not None and not same_origin_module)):
                    self._reply(403, {"error": "local_request_required"})
                    return
                parsed = urlsplit(self.path)
                active_service, active_explorer = (generation_reader.snapshot() if generation_reader is not None
                                                   else (service, explorer))
                if parsed.path == "/v1/knowledge/status" and not parsed.query and generation_reader is not None:
                    self._reply(200, generation_reader.health())
                    return
                if active_explorer is not None:
                    assets = {"/": ("index.html", "text/html; charset=utf-8"),
                              "/explorer.js": ("explorer.js", "text/javascript; charset=utf-8"),
                              "/explorer_graph.js": ("explorer_graph.js", "text/javascript; charset=utf-8"),
                              "/explorer_gpu.js": ("explorer_gpu.js", "text/javascript; charset=utf-8"),
                              "/explorer.css": ("explorer.css", "text/css; charset=utf-8")}
                    if parsed.path in assets and not parsed.query:
                        if not files("security_knowledge_core").joinpath("explorer_assets", assets[parsed.path][0]).is_file():
                            self._reply(404, {"error": "not_found"})
                        else:
                            self._asset(*assets[parsed.path])
                        return
                    if parsed.path == "/v1/explorer/capabilities" and not parsed.query:
                        self._reply(200, {"schema_version": "knowledge-explorer-capabilities/v1",
                                          "search_modes": active_service.search_modes,
                                          "advisory_context": active_explorer.observations is not None,
                                          "gpu_renderer": files("security_knowledge_core").joinpath("explorer_assets", "explorer_gpu.js").is_file()})
                        return
                    if parsed.path == "/v1/explorer/advisory":
                        if active_explorer.observations is None:
                            self._reply(503, {"error": "source_unavailable"})
                            return
                        params = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True,
                                          max_num_fields=3, errors="strict")
                        if set(params) - {"identifier", "limit", "depth"} or any(len(v) != 1 for v in params.values()):
                            raise ValueError("invalid advisory parameters")
                        depth = params.get("depth", ["2"])[0]
                        limit = params.get("limit", ["80"])[0]
                        if not re.fullmatch(r"[1-5]", depth) or not re.fullmatch(r"[0-9]{1,3}", limit):
                            raise ValueError("invalid advisory budget")
                        try:
                            result = active_explorer.advisory_context(params.get("identifier", [""])[0],
                                                               depth=int(depth), limit=int(limit))
                        except (OSError, sqlite3.Error, CorpusMismatchError) as exc:
                            raise SearchUnavailable("advisory unavailable") from exc
                        self._reply(200, active_service._bounded_payload(result))
                        return
                    if parsed.path == "/v1/explorer/graph":
                        params = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True,
                                          max_num_fields=4, errors="strict")
                        if set(params) - {"center", "limit", "depth", "family"} or any(len(v) != 1 for v in params.values()):
                            raise ValueError("invalid graph parameters")
                        limit = params.get("limit", ["80"])[0]
                        if not re.fullmatch(r"[0-9]{1,3}", limit):
                            raise ValueError("invalid graph limit")
                        try:
                            raw_depth = params.get("depth", [None])[0]
                            if raw_depth is not None and not re.fullmatch(r"[0-6]", raw_depth):
                                raise ValueError("invalid graph depth")
                            result = active_explorer.graph(center=params.get("center", [None])[0], limit=int(limit),
                                                    depth=int(raw_depth) if raw_depth is not None else None,
                                                    family=params.get("family", [None])[0])
                        except (OSError, sqlite3.Error, CorpusMismatchError) as exc:
                            raise SearchUnavailable("graph unavailable") from exc
                        self._reply(404 if result["status"] == "not_found" else 200,
                                    active_service._bounded_payload(result))
                        return
                match = re.fullmatch(r"/v1/references/([A-Za-z0-9-]{1,96})", parsed.path)
                if match and not parsed.query:
                    result = active_service.lookup(match[1])
                    self._reply({"found": 200, "not_found": 404, "source_unavailable": 503}[result["status"]],
                                result)
                    return
                if parsed.path == "/v1/search":
                    params = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True,
                                      max_num_fields=4, errors="strict")
                    if set(params) - {"q", "source", "limit", "mode"} or any(len(v) != 1 for v in params.values()):
                        raise ValueError("unexpected query parameters")
                    limit = params.get("limit", ["20"])[0]
                    if not re.fullmatch(r"[0-9]{1,3}", limit):
                        raise ValueError("invalid query limit")
                    self._reply(200, active_service.search(params.get("q", [""])[0],
                                                   mode=params.get("mode", ["lexical"])[0],
                                                   source_id=params.get("source", [None])[0], limit=int(limit)))
                    return
                self._reply(404, {"error": "not_found"})
            except ResponseBudgetExceeded:
                self._reply(503, {"error": "response_budget_exceeded"})
            except SearchUnavailable:
                self._reply(503, {"error": "source_unavailable"})
            except (ValueError, UnicodeError):
                self._reply(400, {"error": "invalid_request"})

        def _method_not_allowed(self):
            self._reply(405, {"error": "method_not_allowed"})

        do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _method_not_allowed

    address = ("127.0.0.1", port)
    if max_workers == 1:
        return _LocalHTTPServer(address, Handler)
    return _BoundedLocalHTTPServer(address, Handler, max_workers=max_workers)


def make_mcp_server(service: ReferenceReadService):
    """Expose only reference lookup and search; use the optional official MCP v1 SDK."""
    try:
        from mcp.server.fastmcp import FastMCP
        from mcp.types import ToolAnnotations
    except ImportError as exc:
        raise SearchUnavailable("install security-knowledge-core[mcp] for the stdio adapter") from exc
    server = FastMCP("Security Knowledge Core")
    annotations = ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                                  idempotentHint=True, openWorldHint=False)

    @server.tool(annotations=annotations, structured_output=True)
    def lookup_reference(identifier: str) -> dict[str, Any]:
        """Look up an identifier in configured public security reference snapshots."""
        return service.lookup(identifier)

    @server.tool(annotations=annotations, structured_output=True)
    def search_references(query: str, mode: str = "lexical",
                          source_id: str | None = None, limit: int = 20) -> dict[str, Any]:
        """Search the configured local public reference index."""
        return service.search(query, mode=mode, source_id=source_id, limit=limit)

    return server


def build_read_service(db: Path | None = None, *,
                       embedding_provider: EmbeddingProvider | None = None,
                       embedding_cache: SQLiteEmbeddingCache | None = None) -> ReferenceReadService:
    """Compose all enabled search modes from the same local graph."""
    if embedding_cache is not None and embedding_provider is None:
        raise ValueError("an embedding cache requires a provider")
    if db is None:
        if embedding_provider is not None:
            raise ValueError("semantic search requires a configured graph database")
        return ReferenceReadService(build_registry())
    path = Path(db).resolve()
    registry = SQLiteGraphReader(path)
    lexical = SQLiteReferenceSearch(path)
    if embedding_provider is None:
        return ReferenceReadService(registry, lexical=lexical)
    try:
        rows = registry.read_public_corpus()
        semantic = SemanticReferenceSearch(rows, embedding_provider, cache=embedding_cache)
    except (OSError, sqlite3.Error, CorpusMismatchError) as exc:
        raise SearchUnavailable("reference corpus unavailable") from exc
    return ReferenceReadService(registry, lexical=lexical, semantic=semantic,
                                hybrid=HybridReferenceSearch(lexical, semantic))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("transport", choices=("rest", "mcp"))
    parser.add_argument("--db", type=Path, help="operator-configured local SQLite graph")
    parser.add_argument("--sync-root", type=Path, help="adopt verified generations from this sync root")
    parser.add_argument("--port", type=int, default=8765, help="loopback REST port")
    parser.add_argument("--http-workers", type=int, choices=range(1, 9), default=1,
                        help="bounded concurrent REST workers (default: 1)")
    args = parser.parse_args(argv)
    if args.db and args.sync_root:
        parser.error("--db and --sync-root are mutually exclusive")
    if args.sync_root:
        from .generation_reader import GenerationReader
        generation_reader = GenerationReader(args.sync_root)
        service = generation_reader
    else:
        generation_reader = None
        service = build_read_service(args.db)
    if args.transport == "mcp":
        make_mcp_server(service).run(transport="stdio")
    else:
        with make_http_server(service, port=args.port, max_workers=args.http_workers,
                              generation_reader=generation_reader) as server:
            server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
