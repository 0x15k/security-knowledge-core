"""Persist attributed public CVE source observations without claiming freshness."""
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from typing import Protocol

from .kev import CVE_PATTERN
from .epss import score_date, validate_score

MAX_BYTES = 40 * 1024 * 1024
SOURCES = {
    "cve": ("knowledge-cve/v1", {"published", "rejected", "not_in_snapshot"}),
    "kev": ("knowledge-kev/v1", {"listed", "not_listed"}),
    "nvd": ("knowledge-nvd/v1", {"found", "not_found"}),
    "epss": ("knowledge-epss/v1", {"found", "not_scored"}),
    "osv": ("knowledge-osv-aliases/v1", {"found", "not_in_snapshot"}),
}


class ObservationStore(Protocol):
    def ingest_profile(self, profile: dict) -> dict: ...
    def history(self, identifier: str, source_id: str, *, limit: int = 10,
                before: int | None = None) -> dict: ...


def check_id(identifier):
    if not isinstance(identifier, str) or not re.fullmatch(CVE_PATTERN, identifier):
        raise ValueError("expected CVE identifier")


def validated_payload(identifier, key, result):
    schema, statuses = SOURCES[key]
    if not isinstance(result, dict):
        raise ValueError("invalid source result")
    status = result.get("status")
    if status == "not_requested" and result == {"status": "not_requested"}:
        return None, "not_requested"
    if result.get("schema_version") != schema or result.get("identifier") != identifier:
        raise ValueError("source envelope mismatch")
    if status == "source_unavailable":
        return None, "source_unavailable"
    if status not in statuses:
        raise ValueError("unknown source status")
    source = result.get("source")
    if key == "cve" and status == "not_in_snapshot" and source is None:
        return None, "unattributed_absence"
    if not isinstance(source, dict) or not isinstance(source.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", source["sha256"]):
        raise ValueError("missing source digest")
    record = result.get("record")
    if key == "osv":
        records = result.get("advisories")
        if not isinstance(records, list) or bool(records) != (status == "found"):
            raise ValueError("invalid OSV alias result")
        seen = set()
        for advisory in records:
            if not isinstance(advisory, dict):
                raise ValueError("invalid OSV advisory")
            aid, aliases = advisory.get("id"), advisory.get("aliases", [])
            if not isinstance(aid, str) or not aid or aid in seen or not isinstance(aliases, list) or any(not isinstance(a, str) for a in aliases):
                raise ValueError("invalid OSV advisory identity")
            if aid != identifier and identifier not in aliases:
                raise ValueError("unrelated OSV advisory")
            seen.add(aid)
    elif status in {"published", "rejected", "listed", "found"}:
        if not isinstance(record, dict):
            raise ValueError("missing native record")
        if key == "cve":
            metadata = record.get("cveMetadata")
            if not isinstance(metadata, dict) or metadata.get("state") != status.upper() or metadata.get("cveId") != identifier:
                raise ValueError("CVE identity or state mismatch")
        elif record.get({"kev": "cveID", "nvd": "id", "epss": "cve"}[key]) != identifier:
            raise ValueError("native identity mismatch")
        if key == "epss":
            score_date(record.get("date"))
            validate_score(record.get("epss"))
            validate_score(record.get("percentile"))
    elif record is not None:
        raise ValueError("unexpected native record")
    payload = json.dumps(result, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    if len(payload.encode("utf-8")) > MAX_BYTES:
        raise ValueError("source observation exceeds size limit")
    return payload, "accepted"


class SQLiteObservationReader:
    """Read an existing observation database without initialization or writes."""

    def __init__(self, path: Path):
        self.path = Path(path).resolve()
        with closing(self._connect()) as db:
            if (db.execute("PRAGMA application_id").fetchone()[0],
                db.execute("PRAGMA user_version").fetchone()[0]) != (1397441359, 1):
                raise ValueError("unsupported observation database")
            db.execute("SELECT sequence FROM observations LIMIT 0")

    def _connect(self):
        return sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True, timeout=5)

    def history(self, identifier, source_id, *, limit=10, before=None):
        check_id(identifier)
        if source_id not in SOURCES or type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("invalid history query")
        if before is not None and (type(before) is not int or not 1 <= before <= 2**63 - 1):
            raise ValueError("invalid history cursor")
        sql = "SELECT sequence,received_at,sha256,payload FROM observations WHERE identifier=? AND source_id=?"
        args = [identifier, source_id]
        if before is not None:
            sql += " AND sequence<?"
            args.append(before)
        with closing(self._connect()) as db:
            rows = db.execute(sql + " ORDER BY sequence DESC LIMIT ?", (*args, limit + 1)).fetchall()
        return {"schema_version": "knowledge-observation-history/v1", "identifier": identifier,
                "source_id": source_id, "next_before": rows[limit-1][0] if len(rows) > limit else None,
                "observations": [{"sequence": seq, "received_at": received, "sha256": digest,
                                  "result": json.loads(payload)} for seq, received, digest, payload in rows[:limit]]}


class SQLiteObservationStore(SQLiteObservationReader):
    """Dedicated append-only observation DB; insertion order is not source chronology."""

    def __init__(self, path: Path):
        self.path = Path(path)
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            app = db.execute("PRAGMA application_id").fetchone()[0]
            if (app, version) == (0, 0):
                if db.execute("SELECT 1 FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' LIMIT 1").fetchone():
                    raise ValueError("expected dedicated empty observation database")
                db.execute("PRAGMA application_id=1397441359")
                db.execute("PRAGMA user_version=1")
            elif (app, version) != (1397441359, 1):
                raise ValueError("unsupported observation database")
            db.execute("""CREATE TABLE IF NOT EXISTS observations (
                sequence INTEGER PRIMARY KEY, identifier TEXT NOT NULL, source_id TEXT NOT NULL,
                received_at TEXT NOT NULL, sha256 TEXT NOT NULL, payload TEXT NOT NULL,
                UNIQUE(identifier, source_id, sha256))""")
            db.execute("CREATE INDEX IF NOT EXISTS observation_history ON observations(identifier, source_id, sequence DESC)")

    def _connect(self):
        return sqlite3.connect(self.path, timeout=5)

    def ingest_profile(self, profile):
        if not isinstance(profile, dict) or profile.get("schema_version") != "knowledge-vulnerability-profile/v1":
            raise ValueError("invalid vulnerability profile")
        identifier = profile.get("identifier")
        check_id(identifier)
        # Validate every source before opening a write transaction.
        prepared = [(key, *validated_payload(identifier, key, profile.get(key))) for key in SOURCES]
        results = []
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            received = datetime.now(timezone.utc).isoformat()
            for key, payload, status in prepared:
                if payload is not None:
                    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
                    cursor = db.execute("""INSERT INTO observations(identifier,source_id,received_at,sha256,payload)
                        VALUES (?,?,?,?,?) ON CONFLICT(identifier,source_id,sha256) DO NOTHING""",
                        (identifier, key, received, digest, payload))
                    status = "stored" if cursor.rowcount else "duplicate"
                results.append({"source_id": key, "status": status})
        return {"schema_version": "knowledge-observation-ingest/v1", "identifier": identifier, "results": results}


def main(argv=None):
    """Explicitly store a public profile produced by the existing profile SDK."""
    import argparse

    parser = argparse.ArgumentParser(description=main.__doc__)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--profile", type=Path, required=True, help="precomputed public profile JSON")
    args = parser.parse_args(argv)
    try:
        with args.profile.open("rb") as stream:
            raw = stream.read(64 * 1024 * 1024 + 1)
        if len(raw) > 64 * 1024 * 1024:
            raise ValueError("profile exceeds input budget")
        profile = json.loads(raw)
        result = SQLiteObservationStore(args.db).ingest_profile(profile)
    except (OSError, ValueError, sqlite3.Error, RecursionError):
        parser.exit(2, "invalid or unavailable public profile or observation store\n")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
