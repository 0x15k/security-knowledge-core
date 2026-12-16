"""Bounded lexical search port and SQLite FTS5 implementation."""
from contextlib import closing
from pathlib import Path
import re
import sqlite3
from typing import Protocol

from .contracts import KnowledgeRecord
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
            rows = db.execute(sql, (*params, limit + 1)).fetchall()
        return {"schema_version": "knowledge-reference-search/v1", "query": query,
                "ranking": "bm25_lower_is_better", "truncated": len(rows) > limit,
                "hits": [{"record": KnowledgeRecord.model_validate_json(payload).model_dump(mode="json"),
                          "score": score} for payload, score in rows[:limit]]}
