"""Bounded lexical search port and SQLite FTS5 implementation."""
from contextlib import closing
from pathlib import Path
import re
import sqlite3
from typing import Protocol

from .contracts import KnowledgeRecord
from .corpus import corpus_manifest
from .registry import NAMESPACES


class ReferenceSearch(Protocol):
    def search(self, query: str, *, source_id: str | None = None, limit: int = 20) -> dict: ...


def match_expression(query):
    if not isinstance(query, str) or not query.strip() or len(query) > 256:
        raise ValueError("search query must contain 1–256 characters")
    terms = re.findall(r"[^\W_]+", query, flags=re.UNICODE)
    if not terms or len(terms) > 16:
        raise ValueError("search query must contain 1–16 terms")
    # FTS syntax supplied by callers is never interpreted as an operator.
    return " AND ".join('"' + term + '"' for term in terms)


class SQLiteReferenceSearch:
    """Read-only queries over the FTS index maintained by SQLiteGraphStore."""

    def __init__(self, path: Path):
        self.path = Path(path)

    def search(self, query, *, source_id=None, limit=20):
        return self._search(query, source_id=source_id, limit=limit, include_manifest=False)

    def search_with_manifest(self, query, *, source_id=None, limit=20):
        """Capture FTS results and complete selected corpus identity in one read transaction."""
        return self._search(query, source_id=source_id, limit=limit, include_manifest=True)

    def _search(self, query, *, source_id, limit, include_manifest):
        expression = match_expression(query)
        if source_id is not None and source_id not in NAMESPACES.values():
            raise ValueError("unknown reference source")
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("search limit must be between 1 and 100")
        sql = """SELECT r.payload, bm25(reference_fts, 8.0, 5.0, 1.0, 2.0)
                 FROM reference_fts JOIN records r ON r.identifier=reference_fts.identifier
                 WHERE reference_fts MATCH ?"""
        params = [expression]
        if source_id is not None:
            sql += " AND r.source_id=?"
            params.append(source_id)
        sql += " ORDER BY 2, r.identifier LIMIT ?"
        with closing(sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)) as db:
            db.execute("BEGIN")
            manifest = None
            if include_manifest:
                corpus_sql = "SELECT payload FROM records"
                corpus_args = ()
                if source_id is not None:
                    corpus_sql += " WHERE source_id=?"
                    corpus_args = (source_id,)
                manifest = corpus_manifest(KnowledgeRecord.model_validate_json(payload)
                                           for (payload,) in db.execute(corpus_sql, corpus_args))
            rows = db.execute(sql, (*params, limit + 1)).fetchall()
        result = {"schema_version": "knowledge-reference-search/v1", "query": query,
                "ranking": "bm25_lower_is_better", "truncated": len(rows) > limit,
                "hits": [{"record": KnowledgeRecord.model_validate_json(payload).model_dump(mode="json"),
                          "score": score} for payload, score in rows[:limit]]}
        if include_manifest:
            result["corpus_manifest"] = manifest
        return result
