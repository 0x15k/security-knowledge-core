"""Optional bounded SQLite cache for normalized public-reference document vectors."""
from contextlib import closing
from hashlib import sha256
from math import fsum, isfinite
from pathlib import Path
import sqlite3
import struct

_APP_ID = 0x534B454D  # SKEM
_SCHEMA_VERSION = 1


class SQLiteEmbeddingCache:
    """Dedicated trusted local file; never stores text, query vectors or records."""

    def __init__(self, path: Path, *, max_entries: int = 10_000):
        if type(max_entries) is not int or not 1 <= max_entries <= 20_000:
            raise ValueError("max_entries must be between 1 and 20000")
        self.path = Path(path).resolve()
        self.max_entries = max_entries
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            identity = db.execute("PRAGMA application_id").fetchone()[0]
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if identity == 0 and version == 0 and not db.execute(
                    "SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                db.execute("CREATE TABLE vectors (key TEXT NOT NULL UNIQUE, "
                           "vector BLOB NOT NULL, checksum BLOB NOT NULL)")
                db.execute(f"PRAGMA application_id={_APP_ID}")
                db.execute(f"PRAGMA user_version={_SCHEMA_VERSION}")
            elif (identity, version) != (_APP_ID, _SCHEMA_VERSION):
                raise ValueError("not a supported embedding cache")
            self._trim(db)

    def _connect(self):
        return sqlite3.connect(self.path.as_uri() + "?mode=rwc", uri=True, timeout=5)

    def _trim(self, db):
        db.execute("DELETE FROM vectors WHERE rowid IN "
                   "(SELECT rowid FROM vectors ORDER BY rowid DESC LIMIT -1 OFFSET ?)",
                   (self.max_entries,))

    def load(self, keys: tuple[str, ...], dimensions: int) -> dict[str, tuple[float, ...]]:
        if not keys:
            return {}
        if len(keys) > 64 or not 1 <= dimensions <= 2048:
            raise ValueError("embedding cache batch or shape outside bounds")
        fmt = struct.Struct(f"<{dimensions}d")
        placeholders = ",".join("?" for _ in keys)
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True, timeout=5)) as db:
            rows = db.execute(f"SELECT key,vector,checksum FROM vectors WHERE key IN ({placeholders}) "
                              "AND length(vector)=? AND length(checksum)=32", (*keys, fmt.size)).fetchall()
        output = {}
        for key, vector, checksum in rows:
            if not isinstance(vector, bytes) or sha256(vector).digest() != checksum:
                continue
            values = fmt.unpack(vector)
            if all(isfinite(x) and abs(x) <= 1.000000001 for x in values) and abs(
                    fsum(x * x for x in values) - 1.0) <= 1e-9:
                output[key] = values
        return output

    def save(self, vectors: dict[str, tuple[float, ...]]) -> None:
        if not vectors:
            return
        if len(vectors) > 64 or any(not 1 <= len(v) <= 2048 for v in vectors.values()):
            raise ValueError("embedding cache batch or shape outside bounds")
        rows = []
        for key, values in vectors.items():
            data = struct.pack(f"<{len(values)}d", *values)
            rows.append((key, data, sha256(data).digest()))
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.executemany("INSERT INTO vectors(key,vector,checksum) VALUES (?,?,?) "
                           "ON CONFLICT(key) DO UPDATE SET vector=excluded.vector,checksum=excluded.checksum", rows)
            self._trim(db)
