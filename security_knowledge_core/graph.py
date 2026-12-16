"""Storage port and local SQLite implementation for public reference snapshots."""
from collections.abc import Iterable
from contextlib import closing
from pathlib import Path
import sqlite3
from typing import Protocol

from .contracts import KnowledgeRecord, ReferenceFound, ReferenceMiss, ReferenceQuery, ReferenceResult
from .corpus import CorpusBudgetExceeded, CorpusMismatchError, MAX_BYTES, MAX_RECORDS
from .registry import NAMESPACES
from .sqlite_manifest import ALL_SOURCES, GRAPH_VERSION, MANIFEST_SCHEMA, rebuild_manifests


class GraphStore(Protocol):
    def replace_source(self, source_id: str, records: Iterable[KnowledgeRecord]) -> int: ...
    def lookup(self, query: ReferenceQuery) -> ReferenceResult: ...
    def neighbors(self, query: ReferenceQuery, *, limit: int = 100) -> dict: ...


SCHEMA = """
CREATE TABLE IF NOT EXISTS sources (source_id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS records (
    identifier TEXT PRIMARY KEY, source_id TEXT NOT NULL REFERENCES sources(source_id),
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS records_source ON records(source_id);
CREATE TABLE IF NOT EXISTS edges (
    asserted_by TEXT NOT NULL REFERENCES records(identifier) ON DELETE CASCADE,
    start TEXT NOT NULL, end TEXT NOT NULL, relation TEXT NOT NULL,
    PRIMARY KEY (asserted_by, start, end, relation)
);
CREATE INDEX IF NOT EXISTS edges_start ON edges(start);
CREATE INDEX IF NOT EXISTS edges_end ON edges(end);
"""


FTS_SCHEMA = """
CREATE VIRTUAL TABLE IF NOT EXISTS reference_fts USING fts5(
    identifier, title, statement, category, tokenize='unicode61'
);
CREATE TRIGGER IF NOT EXISTS records_fts_insert AFTER INSERT ON records BEGIN
    INSERT INTO reference_fts(identifier,title,statement,category)
    VALUES (new.identifier, json_extract(new.payload,'$.title'),
            json_extract(new.payload,'$.statement'), json_extract(new.payload,'$.category'));
END;
CREATE TRIGGER IF NOT EXISTS records_fts_delete AFTER DELETE ON records BEGIN
    DELETE FROM reference_fts WHERE identifier=old.identifier;
END;
CREATE TRIGGER IF NOT EXISTS records_fts_update AFTER UPDATE ON records BEGIN
    DELETE FROM reference_fts WHERE identifier=old.identifier;
    INSERT INTO reference_fts(identifier,title,statement,category)
    VALUES (new.identifier, json_extract(new.payload,'$.title'),
            json_extract(new.payload,'$.statement'), json_extract(new.payload,'$.category'));
END;
"""


def canonical_id(identifier: str) -> str:
    if ReferenceQuery(identifier=identifier).identifier != identifier:
        raise ValueError("expected canonical reference identifier")
    if identifier.split("-", 1)[0] not in NAMESPACES:
        raise ValueError("unsupported public reference namespace")
    return identifier


class SQLiteGraphReader:
    """Read-only reference access; never creates or migrates a database."""

    def __init__(self, path: Path):
        self.path = Path(path).resolve()

    def _connect(self):
        return sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True, timeout=5)

    def lookup(self, query):
        identifier = query.identifier
        source_id = NAMESPACES.get(identifier.split("-", 1)[0])
        with closing(self._connect()) as db, db:
            db.execute("BEGIN")
            row = db.execute("SELECT payload FROM records WHERE identifier=?", (identifier,)).fetchone()
            if row:
                return ReferenceFound(record=KnowledgeRecord.model_validate_json(row[0]))
            present = db.execute("SELECT 1 FROM sources WHERE source_id=?", (source_id,)).fetchone()
        return ReferenceMiss(identifier=identifier, status="not_found" if present else "source_unavailable")

    def read_public_corpus(self) -> tuple[KnowledgeRecord, ...]:
        """Read one bounded SQLite snapshot and close it before any model runs."""
        records = []
        remaining = MAX_BYTES
        with closing(self._connect()) as db, db:
            db.execute("BEGIN")
            rows = db.execute(
                "SELECT CASE WHEN length(CAST(payload AS BLOB)) <= ? THEN payload END, "
                "length(CAST(payload AS BLOB)) FROM records ORDER BY identifier LIMIT ?",
                (MAX_BYTES, MAX_RECORDS + 1),
            )
            for payload, size in rows:
                if payload is None or size > remaining or len(records) >= MAX_RECORDS:
                    raise CorpusBudgetExceeded("graph corpus exceeds read budget")
                remaining -= size
                record = KnowledgeRecord.model_validate_json(payload)
                if record.scope != "public_reference":
                    raise CorpusMismatchError("graph corpus contains a non-public record")
                records.append(record)
        return tuple(records)

    def neighbors(self, query, *, limit=100):
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("neighbor limit must be between 1 and 1000")
        identifier = query.identifier
        with closing(self._connect()) as db:
            rows = db.execute("""SELECT e.start,e.end,e.relation,e.asserted_by,r.source_id,r.payload
                FROM edges e JOIN records r ON r.identifier=e.asserted_by
                WHERE e.start=? OR e.end=? ORDER BY e.start,e.end,e.relation,e.asserted_by LIMIT ?""",
                (identifier, identifier, limit + 1)).fetchall()
        return {"schema_version": "knowledge-graph-neighbors/v1", "identifier": identifier,
                "truncated": len(rows) > limit, "assertions": [
                    {"from": start, "to": end, "relation": relation, "asserted_by": asserted_by,
                     "source_id": source_id, "source": KnowledgeRecord.model_validate_json(payload).source.model_dump(mode="json")}
                    for start, end, relation, asserted_by, source_id, payload in rows[:limit]]}


class SQLiteGraphStore(SQLiteGraphReader):
    """A rebuildable, source-partitioned reference index, not an evidence store."""

    def __init__(self, path: Path):
        self.path = Path(path).resolve()
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0, 1, 2, GRAPH_VERSION):
                raise ValueError("unsupported graph storage version")
            if version == GRAPH_VERSION:
                return
            # sqlite3.executescript would commit the active transaction; execute
            # complete SQL statements instead, including multi-line triggers.
            pending = ""
            for line in (SCHEMA + FTS_SCHEMA + MANIFEST_SCHEMA).splitlines(keepends=True):
                pending += line
                if sqlite3.complete_statement(pending):
                    db.execute(pending)
                    pending = ""
            db.execute("DELETE FROM reference_fts")
            db.execute("""INSERT INTO reference_fts(identifier,title,statement,category)
                SELECT identifier,json_extract(payload,'$.title'),
                       json_extract(payload,'$.statement'),json_extract(payload,'$.category') FROM records""")
            rebuild_manifests(db)
            db.execute(f"PRAGMA user_version={GRAPH_VERSION}")

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def replace_source(self, source_id, records):
        if source_id not in NAMESPACES.values():
            raise ValueError("unknown graph source")
        count = 0
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR IGNORE INTO sources VALUES (?)", (source_id,))
            db.execute("DELETE FROM records WHERE source_id=?", (source_id,))
            for record in records:
                if not isinstance(record, KnowledgeRecord) or record.scope != "public_reference":
                    raise ValueError("only public reference records are accepted")
                identifier = canonical_id(record.identifier)
                if NAMESPACES.get(identifier.split("-", 1)[0]) != source_id:
                    raise ValueError("record namespace does not belong to source")
                db.execute("INSERT INTO records VALUES (?, ?, ?)", (identifier, source_id, record.model_dump_json()))
                for edge in set(record.relationships):
                    start, end = canonical_id(edge.source_id), canonical_id(edge.target_id)
                    if identifier not in (start, end) or not edge.relation.strip():
                        raise ValueError("invalid incident relationship")
                    db.execute("INSERT INTO edges VALUES (?, ?, ?, ?)", (identifier, start, end, edge.relation))
                count += 1
            if not count:
                raise ValueError("refusing empty source replacement")
            rebuild_manifests(db, (source_id, ALL_SOURCES))
        return count
