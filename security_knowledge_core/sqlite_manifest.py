"""Transactional corpus manifest metadata for the SQLite reference graph."""
import re

from .sqlite_records import decode_public_record
from .corpus import CorpusBudgetExceeded, CorpusMismatchError, MAX_RECORDS, corpus_manifest
from .registry import NAMESPACES

GRAPH_VERSION = 3
ALL_SOURCES = "*"
SELECTIONS = (ALL_SOURCES, *sorted(set(NAMESPACES.values())))

MANIFEST_SCHEMA = """
CREATE TABLE IF NOT EXISTS corpus_manifests (
    selection TEXT PRIMARY KEY, records INTEGER NOT NULL, sha256 TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS records_manifest_insert AFTER INSERT ON records BEGIN
    DELETE FROM corpus_manifests WHERE selection IN ('*', new.source_id);
END;
CREATE TRIGGER IF NOT EXISTS records_manifest_delete AFTER DELETE ON records BEGIN
    DELETE FROM corpus_manifests WHERE selection IN ('*', old.source_id);
END;
CREATE TRIGGER IF NOT EXISTS records_manifest_update AFTER UPDATE ON records BEGIN
    DELETE FROM corpus_manifests WHERE selection IN ('*', old.source_id, new.source_id);
END;
"""


def scan_manifest(db, source_id=None):
    sql = "SELECT identifier, source_id, payload FROM records"
    args = ()
    if source_id is not None:
        sql += " WHERE source_id=?"
        args = (source_id,)
    return corpus_manifest(decode_public_record(*row)
                           for row in db.execute(sql, args))


def rebuild_manifests(db, selections=SELECTIONS):
    """Caller owns the write transaction; over-budget corpora remain unverified."""
    for selection in selections:
        db.execute("DELETE FROM corpus_manifests WHERE selection=?", (selection,))
        try:
            manifest = scan_manifest(db, None if selection == ALL_SOURCES else selection)
        except CorpusBudgetExceeded:
            # Preserve graph ingestion and lexical search even beyond strict-search limits.
            continue
        db.execute("INSERT INTO corpus_manifests VALUES (?,?,?)",
                   (selection, manifest["records"], manifest["sha256"]))


def read_manifest(db, source_id=None):
    """Read within the same transaction as FTS; never trust a missing v3 manifest."""
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if version == 2:
        # Read-only compatibility with pre-manifest FTS databases.
        return scan_manifest(db, source_id)
    if version != GRAPH_VERSION:
        raise CorpusMismatchError("unsupported lexical graph schema")
    row = db.execute("SELECT records,sha256 FROM corpus_manifests WHERE selection=?",
                     (ALL_SOURCES if source_id is None else source_id,)).fetchone()
    if (row is None or type(row[0]) is not int or not 0 <= row[0] <= MAX_RECORDS
            or not isinstance(row[1], str) or not re.fullmatch(r"[0-9a-f]{64}", row[1])):
        raise CorpusMismatchError("corpus manifest unavailable; reingest or rebuild the graph")
    return {"schema_version": "knowledge-corpus-manifest/v1", "records": row[0], "sha256": row[1]}
