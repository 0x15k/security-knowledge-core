"""Opt-in knowledge sync: refresh official snapshots once, then publish a verified generation.

``security-knowledge sync run --root DIR`` is a single, finite run meant for an
external scheduler (launchd or cron). It is never a daemon. Each run:

1. refreshes official snapshots through :func:`refresh.run_refresh` (the
   ``refresh once`` API) into ``DIR/sources``;
2. selects one validated input per source, falling back per source to the last
   verified input when a fresh snapshot is invalid, older, or shrinks too much;
3. ingests the inputs into a brand-new SQLite/FTS5 database inside a staging
   directory and verifies counts, corpus manifests, integrity and lookups;
4. writes a generation manifest and atomically switches ``DIR/current``, keeping
   ``DIR/previous`` for rollback.

Readers point at ``DIR/current/knowledge.db``. Nothing here downloads models,
infers vulnerabilities, or sends telemetry.
"""
import argparse
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from hashlib import sha256
from importlib.resources import files
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import sqlite3
import sys
import tempfile
from xml.sax.saxutils import escape

from .contracts import ReferenceFound, ReferenceQuery
from .corpus import CorpusMismatchError
from .cwe import load_snapshot
from .graph import SQLiteGraphReader, SQLiteGraphStore
from .ingest import ingest
from .kev import parse_catalog, read_valid as read_valid_kev, release_time
from .owasp import load_records
from .refresh import attack_snapshot, providers as refresh_providers, run_refresh
from .refresh_taxonomy import (ATTACK_COLLECTIONS, package_version, validate_attack, validate_capec,
                               version_key)
from .registry import ReferenceConfig
from .search import SQLiteReferenceSearch
from .sqlite_manifest import ALL_SOURCES, GRAPH_VERSION, read_manifest

RUN_SCHEMA = "knowledge-sync-run/v1"
GENERATION_SCHEMA = "knowledge-sync-generation/v1"
GRAPH_SOURCES = ("attack", "capec", "cwe", "owasp")
REMOTE_SOURCES = ("attack", "capec", "cwe", "kev", "owasp")
SIDE_SOURCES = ("kev",)
UNSUPPORTED = {
    "cve": "official cvelistV5 bulk cache exists; native bulk sync is not implemented; an operator-provisioned directory is supported",
    "osv": "official OSV bulk and incremental dumps exist; native bulk sync is not implemented",
    "nvd": "official NVD JSON 2.0 feeds exist; native bulk sync is not implemented",
    "epss": "official FIRST daily CSV exists; native bulk sync is not implemented",
}
SHRINK_LIMIT = 0.10
DEFAULT_KEEP = 3
VALIDATION_ERRORS = (OSError, ValueError, TypeError, KeyError, RecursionError)


class SyncBusy(RuntimeError):
    """Another sync holds the root lock."""


class GenerationInvalid(RuntimeError):
    """A generation failed verification and must not be served."""


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def _now_precise():
    return datetime.now(timezone.utc)


def _iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _digest(path):
    hasher = sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(block)
    return hasher.hexdigest()


def _fsync_dir(path):
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _write_json(path, data):
    payload = (json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode()
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, prefix="." + path.name) as handle:
        staged = Path(handle.name)
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    try:
        os.replace(staged, path)
    finally:
        staged.unlink(missing_ok=True)


class Layout:
    def __init__(self, root, attack_domain="enterprise"):
        if attack_domain not in ATTACK_COLLECTIONS:
            raise ValueError("unknown ATT&CK domain")
        self.root = Path(root).expanduser().absolute()
        self.attack_domain = attack_domain
        self.sources = self.root / "sources"
        self.generations = self.root / "generations"
        self.current = self.root / "current"
        self.previous = self.root / "previous"
        self.state = self.root / "state"
        self.lock = self.root / "sync.lock"

    def snapshot(self, source_id):
        return {"cwe": self.sources / "cwe.json", "kev": self.sources / "kev.json",
                "owasp": self.sources / "owasp.json",
                "capec": self.sources / "capec.zip",
                "attack": attack_snapshot(self.sources, self.attack_domain)}.get(source_id)

    def input_name(self, source_id):
        return {"cwe": "cwe.json", "owasp": "owasp.json", "kev": "kev.json", "capec": "capec.zip",
                "attack": f"attack-{self.attack_domain}.json"}[source_id]

    def generation(self, link):
        """Resolve a current/previous link to a generation directory inside this root."""
        try:
            target = os.readlink(link)
        except (FileNotFoundError, OSError):
            return None
        path = (link.parent / target).resolve()
        if path.parent != self.generations.resolve() or not path.is_dir():
            return None
        return path


@contextmanager
def _root_lock(layout):
    import fcntl

    layout.root.mkdir(parents=True, exist_ok=True)
    with layout.lock.open("a+b") as handle:
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise SyncBusy("another knowledge sync is running") from exc
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


# --- input validation -------------------------------------------------------

def _bundled(name):
    return files("security_knowledge_core").joinpath("data", name)


def _check(source_id, path, layout):
    """Validate one candidate input; return its description or raise."""
    if source_id == "cwe":
        data = load_snapshot(path)
        return {"revision": data["source"]["revision"], "snapshot_at": data["source"]["snapshot_at"],
                "records": len(data["names"]), "floor": version_key(data["source"]["revision"])}
    if source_id == "owasp":
        records = load_records(path)
        with path.open("rb") as stream:
            snapshot = json.loads(stream.read())
        if snapshot.get("schema") != "owasp-mas-public/v2":
            raise ValueError("downstream OWASP projections are not sync sources")
        meta = snapshot["meta"]
        revision = ",".join(f"{name}@{meta['sources'][name]['ref']}" for name in sorted(meta["sources"]))
        return {"revision": revision, "snapshot_at": meta["generated_at"], "records": len(records),
                "floor": version_key(meta["sources"]["maswe"]["version"][1:])}
    if source_id == "capec":
        _, provenance, count = validate_capec(path)
        return {"revision": provenance["revision"], "snapshot_at": provenance["snapshot_at"], "records": count,
                "floor": version_key(provenance["revision"])}
    if source_id == "attack":
        _, provenance, count = validate_attack(path, layout.attack_domain)
        return {"revision": provenance["revision"], "snapshot_at": provenance["snapshot_at"], "records": count,
                "floor": version_key(provenance["version"])}
    if source_id == "kev":
        data = parse_catalog(read_valid_kev(Path(path)))
        return {"revision": data["catalogVersion"], "snapshot_at": data["dateReleased"],
                "records": data["count"], "floor": release_time(data["dateReleased"])}
    raise ValueError("unknown source")


def _candidates(source_id, layout, active):
    """Fresh snapshot first, then the last verified input, then rollback copies."""
    fresh = layout.snapshot(source_id)
    if fresh is not None:
        yield "synced", fresh
    if active is not None:
        yield "last_verified", active / "inputs" / layout.input_name(source_id)
    if fresh is not None:
        yield "rollback_copy", fresh.with_suffix(fresh.suffix + ".previous")
    if source_id == "cwe":
        yield "bundled", _bundled("cwe_names.json")
    if source_id == "owasp":
        yield "bundled", _bundled("owasp_mas.json")


def _select(source_id, layout, active, active_manifest, allow_shrink):
    """Pick the first acceptable input; record why better candidates were rejected."""
    previous = (active_manifest or {}).get("sources", {}).get(source_id)
    same_domain = (active_manifest or {}).get("attack_domain") == layout.attack_domain or source_id != "attack"
    rejected = []
    for origin, path in _candidates(source_id, layout, active):
        try:
            with path.open("rb"):
                pass
        except OSError:
            continue
        try:
            info = _check(source_id, path, layout)
        except VALIDATION_ERRORS as exc:
            rejected.append({"origin": origin, "reason": "invalid", "error_type": type(exc).__name__})
            continue
        if previous and same_domain and origin != "last_verified":
            if info["floor"] is not None and previous.get("floor") is not None:
                old_floor = previous["floor"]
                if source_id == "kev":
                    old_floor = release_time(previous["snapshot_at"])
                else:
                    old_floor = tuple(old_floor)
                if info["floor"] < old_floor:
                    rejected.append({"origin": origin, "reason": "older_than_active"})
                    continue
            if not allow_shrink and info["records"] < previous["records"] * (1 - SHRINK_LIMIT):
                rejected.append({"origin": origin, "reason": "shrink_guard",
                                 "records": info["records"], "active_records": previous["records"]})
                continue
        info.update(origin=origin, path=path, sha256=_digest(path))
        return info, rejected
    return None, rejected


# --- generation build and verification --------------------------------------

def _fingerprint(layout, inputs):
    material = {"builder": package_version(), "graph_version": GRAPH_VERSION, "attack_domain": layout.attack_domain,
                "inputs": {key: value["sha256"] for key, value in sorted(inputs.items())}}
    return sha256(json.dumps(material, sort_keys=True).encode()).hexdigest()


def _manifest_floor(info):
    floor = info["floor"]
    if floor is None:
        return None
    return list(floor) if isinstance(floor, tuple) else info["snapshot_at"]


def build_generation(layout, inputs, staging):
    """Ingest validated inputs into a new database and return its manifest."""
    copied = staging / "inputs"
    copied.mkdir()
    for source_id, info in inputs.items():
        destination = copied / layout.input_name(source_id)
        with info["path"].open("rb") as source, destination.open("xb") as target:
            shutil.copyfileobj(source, target)
            target.flush()
            os.fsync(target.fileno())
        if _digest(destination) != info["sha256"]:
            raise GenerationInvalid("input changed while staging")
    graph = [key for key in GRAPH_SOURCES if key in inputs]
    config = ReferenceConfig(
        cwe_snapshot=copied / layout.input_name("cwe"), owasp_snapshot=copied / layout.input_name("owasp"),
        capec_archive=copied / layout.input_name("capec") if "capec" in inputs else None,
        attack_bundle=copied / layout.input_name("attack") if "attack" in inputs else None,
        attack_revision=inputs["attack"]["revision"] if "attack" in inputs else None)
    database = staging / "knowledge.db"
    report = ingest(SQLiteGraphStore(database), config, graph)
    imported = {item["source_id"]: item for item in report["results"]}
    sources = {}
    for source_id, info in inputs.items():
        entry = {"origin": info["origin"], "input": f"inputs/{layout.input_name(source_id)}",
                 "sha256": info["sha256"], "revision": info["revision"], "snapshot_at": info["snapshot_at"],
                 "records": info["records"], "floor": _manifest_floor(info)}
        if source_id in graph:
            result = imported.get(source_id, {})
            if result.get("status") != "imported" or result.get("records") != info["records"]:
                raise GenerationInvalid(f"{source_id} ingest did not match validated input")
        sources[source_id] = entry
    with closing(sqlite3.connect(database)) as db:
        for source_id in graph:
            manifest = read_manifest(db, source_id)
            sources[source_id]["corpus_sha256"] = manifest["sha256"]
            probe = db.execute("SELECT identifier FROM records WHERE source_id=? ORDER BY identifier LIMIT 1",
                               (source_id,)).fetchone()
            sources[source_id]["probe"] = probe[0]
        corpus = read_manifest(db)
        db.execute("VACUUM")
    for path in (database, *copied.iterdir()):
        path.chmod(0o444)
    return {"schema_version": GENERATION_SCHEMA, "builder": package_version(), "graph_version": GRAPH_VERSION,
            "attack_domain": layout.attack_domain, "fingerprint": _fingerprint(layout, inputs),
            "database": {"path": "knowledge.db", "sha256": _digest(database), "bytes": database.stat().st_size},
            "corpus": {"records": corpus["records"], "sha256": corpus["sha256"]}, "sources": sources}


def read_generation(path):
    manifest = json.loads((Path(path) / "manifest.json").read_bytes())
    if not isinstance(manifest, dict) or manifest.get("schema_version") != GENERATION_SCHEMA:
        raise GenerationInvalid("unknown generation manifest")
    return manifest


def verify_generation(path):
    """Prove that a generation is complete and self-consistent before serving it."""
    path = Path(path)
    try:
        manifest = read_generation(path)
        database = path / manifest["database"]["path"]
        if _digest(database) != manifest["database"]["sha256"]:
            raise GenerationInvalid("database digest mismatch")
        graph = [key for key in GRAPH_SOURCES if key in manifest["sources"]]
        for source_id, entry in manifest["sources"].items():
            if _digest(path / entry["input"]) != entry["sha256"]:
                raise GenerationInvalid(f"{source_id} input digest mismatch")
        with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok" or db.execute("PRAGMA foreign_key_check").fetchall():
                raise GenerationInvalid("database integrity check failed")
            total = 0
            for source_id in graph:
                entry = manifest["sources"][source_id]
                stored = read_manifest(db, source_id)
                rows = db.execute("SELECT count(*) FROM records WHERE source_id=?", (source_id,)).fetchone()[0]
                if stored["records"] != entry["records"] or rows != entry["records"] or stored["sha256"] != entry["corpus_sha256"]:
                    raise GenerationInvalid(f"{source_id} corpus does not match manifest")
                total += rows
            corpus = read_manifest(db, None)
            fts = db.execute("SELECT count(*) FROM reference_fts").fetchone()[0]
            if corpus != {"schema_version": corpus["schema_version"], **manifest["corpus"]} or corpus["records"] != total or fts != total:
                raise GenerationInvalid("corpus or FTS index does not match manifest")
        reader, search = SQLiteGraphReader(database), SQLiteReferenceSearch(database)
        for source_id in graph:
            entry = manifest["sources"][source_id]
            found = reader.lookup(ReferenceQuery(identifier=entry["probe"]))
            if not isinstance(found, ReferenceFound):
                raise GenerationInvalid(f"{source_id} probe lookup failed")
            if source_id in ("capec", "attack") and found.record.source.archive_sha256 != entry["sha256"]:
                raise GenerationInvalid(f"{source_id} provenance does not match input")
            terms = re.findall(r"[^\W_]+", found.record.title or "")[:8] or re.findall(r"[^\W_]+", entry["probe"])
            hits = search.search(" ".join(terms), source_id=source_id, limit=100)["hits"]
            if not any(hit["record"]["identifier"] == entry["probe"] for hit in hits):
                raise GenerationInvalid(f"{source_id} FTS probe failed")
        if "kev" in manifest["sources"]:
            entry = manifest["sources"]["kev"]
            if parse_catalog(read_valid_kev(path / entry["input"]))["count"] != entry["records"]:
                raise GenerationInvalid("kev count does not match manifest")
        return manifest
    except GenerationInvalid:
        raise
    except (*VALIDATION_ERRORS, sqlite3.Error, CorpusMismatchError) as exc:
        raise GenerationInvalid(f"generation verification failed: {type(exc).__name__}") from exc


# --- activation ---------------------------------------------------------------

def _point(layout, link, target):
    temporary = layout.root / f".{link.name}.{os.getpid()}.tmp"
    temporary.unlink(missing_ok=True)
    # Resolve the symlink's parent before calculating a relative target.  On
    # macOS `/var` aliases `/private/var`; calculating from the unresolved root
    # would turn an already-resolved target into `/private/private/...`.
    os.symlink(os.path.relpath(target, link.parent.resolve()), temporary)
    os.replace(temporary, link)


def _activate(layout, generation, old):
    if old is not None:
        _point(layout, layout.previous, old)
    _point(layout, layout.current, generation)
    _fsync_dir(layout.root)


def _remove_tree(path):
    def writable(function, target, _):
        os.chmod(target, 0o700 if os.path.isdir(target) else 0o600)
        function(target)
    shutil.rmtree(path, onexc=writable) if sys.version_info >= (3, 12) else shutil.rmtree(path, onerror=writable)


def prune(layout, keep=DEFAULT_KEEP):
    if not layout.generations.is_dir():
        return []
    protected = {layout.generation(layout.current), layout.generation(layout.previous)}
    generations = sorted((path for path in layout.generations.iterdir()
                          if path.is_dir() and not path.name.startswith(".")), reverse=True)
    removed = []
    for index, path in enumerate(generations):
        if path.resolve() in protected or index < keep:
            continue
        _remove_tree(path)
        removed.append(path.name)
    for stale in layout.generations.glob(".staging-*"):
        _remove_tree(stale)
    return removed


# --- commands -----------------------------------------------------------------

def _report(status, started, **extra):
    return {"schema_version": RUN_SCHEMA, "status": status, "started_at": _iso(started),
            "finished_at": _iso(_now()), "unsupported": [{"source_id": key, "reason": value}
                                                          for key, value in sorted(UNSUPPORTED.items())], **extra}


def run(root, *, sources=None, offline=False, attack_domain="enterprise", allow_shrink=False,
        keep=DEFAULT_KEEP, providers=None):
    """One finite sync run; returns a machine-readable report and never raises on source failure."""
    layout = Layout(root, attack_domain)
    started = _now()
    if type(keep) is not int or keep < 2:
        raise ValueError("keep at least two generations")
    try:
        with _root_lock(layout):
            report = _run_locked(layout, started, sources, offline, allow_shrink, keep, providers)
    except SyncBusy:
        return _report("busy", started, generation=None, sources=[])
    _write_json(layout.state / "last-run.json", report)
    return report


def _run_locked(layout, started, sources, offline, allow_shrink, keep, providers):
    layout.sources.mkdir(parents=True, exist_ok=True)
    layout.generations.mkdir(parents=True, exist_ok=True)
    prune(layout, keep)  # also clears staging left by an interrupted run
    refreshed = {}
    refresh_report = None
    if not offline:
        registry = providers if providers is not None else refresh_providers(layout.attack_domain)
        refresh_report = run_refresh(layout.sources, sources, providers=registry)
        refreshed = {item["source_id"]: item for item in refresh_report["results"]}

    active = layout.generation(layout.current)
    active_manifest, active_error = None, None
    if active is not None:
        try:
            active_manifest = verify_generation(active)
        except GenerationInvalid as exc:
            active_error = str(exc)
            active = None

    inputs, results = {}, {}
    for source_id in (*GRAPH_SOURCES, *SIDE_SOURCES):
        info, rejected = _select(source_id, layout, active, active_manifest, allow_shrink)
        refresh = refreshed.get(source_id)
        entry = {"source_id": source_id, "rejected": rejected}
        if refresh is not None:
            entry["refresh"] = refresh["status"]
            if refresh["status"] == "failed":
                entry["error_type"] = refresh.get("error_type")
        if info is None:
            entry.update(status="failed" if refresh is not None or rejected else "unavailable")
        else:
            inputs[source_id] = info
            entry.update(origin=info["origin"], revision=info["revision"], records=info["records"])
        results[source_id] = entry

    fingerprint = _fingerprint(layout, inputs)
    generation, activated, held = None, False, False
    hold = _read_hold(layout)
    if active_manifest is not None and active_manifest["fingerprint"] == fingerprint:
        generation = active
    elif active_manifest is not None and hold == fingerprint:
        # An operator rolled this exact content back; wait for different upstream content.
        generation, held = active, True
        for source_id, entry in results.items():
            served = active_manifest["sources"].get(source_id)
            if "status" not in entry and served is not None and served["sha256"] != inputs[source_id]["sha256"]:
                entry.update(status="unchanged", held=True, origin="last_verified",
                             revision=served["revision"], records=served["records"])
                inputs[source_id] = {**inputs[source_id], "sha256": served["sha256"]}
    else:
        layout.generations.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(dir=layout.generations, prefix=".staging-"))
        staging.chmod(0o755)  # readers may run as another local user
        try:
            manifest = build_generation(layout, inputs, staging)
            # Microsecond UTC ids sort chronologically, which pruning relies on.
            manifest["id"] = f"{_now_precise():%Y%m%dT%H%M%S.%fZ}-{fingerprint[:12]}"
            manifest["created_at"] = _iso(started)
            _write_json(staging / "manifest.json", manifest)
            (staging / "manifest.json").chmod(0o444)
            verify_generation(staging)
            final = layout.generations / manifest["id"]
            if final.exists():
                raise GenerationInvalid("generation id already exists")
            os.rename(staging, final)
            _fsync_dir(layout.generations)
            _activate(layout, final, active)
            try:
                verify_generation(layout.current)
            except GenerationInvalid:
                if active is not None:
                    _point(layout, layout.current, active)
                else:
                    layout.current.unlink(missing_ok=True)
                _fsync_dir(layout.root)
                raise
            generation, activated = final, True
            (layout.state / "rollback-hold.json").unlink(missing_ok=True)
        except (GenerationInvalid, *VALIDATION_ERRORS, sqlite3.Error, CorpusMismatchError) as exc:
            if staging.exists():
                _remove_tree(staging)
            served = (active_manifest or {}).get("sources", {})
            for source_id, entry in results.items():
                same = source_id in inputs and served.get(source_id, {}).get("sha256") == inputs[source_id]["sha256"]
                entry.setdefault("status", "unchanged" if same and entry.get("refresh") != "failed" else "failed")
            return _report("failed", started, generation={"activated": False,
                           "current": _name(layout.generation(layout.current)),
                           "error_type": type(exc).__name__, "detail": str(exc)},
                           sources=sorted(results.values(), key=lambda item: item["source_id"]),
                           refresh=refresh_report, active_error=active_error)

    for source_id, entry in results.items():
        if "status" in entry:
            continue
        before = (active_manifest or {}).get("sources", {}).get(source_id, {}).get("sha256")
        failed = entry.get("refresh") == "failed" or any(item["origin"] == "synced" for item in entry["rejected"])
        if failed:
            entry["status"] = "failed"
        else:
            entry["status"] = "unchanged" if before == inputs[source_id]["sha256"] else "updated"
        entry["changed"] = before != inputs[source_id]["sha256"]
    removed = prune(layout, keep)
    ordered = sorted(results.values(), key=lambda item: item["source_id"])
    failures = sum(item["status"] == "failed" for item in ordered)
    return _report("held" if held else "partial" if failures else "ok", started,
                   generation={"activated": activated, "held": held, "current": _name(generation),
                               "previous": _name(layout.generation(layout.previous)), "pruned": removed,
                               "database": str(layout.current / "knowledge.db")},
                   sources=ordered, refresh=refresh_report, active_error=active_error)


def _read_hold(layout):
    try:
        hold = json.loads((layout.state / "rollback-hold.json").read_bytes())
        return hold["fingerprint"] if isinstance(hold, dict) else None
    except (OSError, ValueError, KeyError):
        return None


def _name(path):
    return None if path is None else Path(path).name


def rollback(root):
    layout = Layout(root)
    started = _now()
    try:
        with _root_lock(layout):
            current, previous = layout.generation(layout.current), layout.generation(layout.previous)
            if previous is None:
                return _report("failed", started, action="rollback", detail="no previous generation")
            try:
                verify_generation(previous)
            except GenerationInvalid as exc:
                return _report("failed", started, action="rollback", detail=str(exc))
            if current is not None:
                try:
                    rolled_back = read_generation(current)["fingerprint"]
                    _write_json(layout.state / "rollback-hold.json",
                                {"fingerprint": rolled_back, "generation": current.name, "created_at": _iso(started)})
                except (GenerationInvalid, *VALIDATION_ERRORS):
                    pass
            _point(layout, layout.current, previous)
            if current is not None:
                _point(layout, layout.previous, current)
            _fsync_dir(layout.root)
            return _report("ok", started, action="rollback", current=previous.name,
                           previous=_name(current))
    except SyncBusy:
        return _report("busy", started, action="rollback")


def status(root, *, verify=False, max_age_hours=None, require_ok=False):
    if max_age_hours is not None and (type(max_age_hours) not in (int, float) or max_age_hours <= 0):
        raise ValueError("max age must be positive hours")
    layout = Layout(root)
    current = layout.generation(layout.current)
    result = {"schema_version": "knowledge-sync-status/v1", "root": str(layout.root),
              "current": _name(current), "previous": _name(layout.generation(layout.previous)),
              "database": str(layout.current / "knowledge.db") if current else None}
    if current is not None:
        try:
            manifest = verify_generation(current) if verify else read_generation(current)
            result["verified"] = verify
            result["sources"] = {key: {name: value for name, value in entry.items()
                                       if name in ("revision", "records", "origin", "snapshot_at")}
                                 for key, entry in manifest["sources"].items()}
        except GenerationInvalid as exc:
            result["error"] = str(exc)
    try:
        result["last_run"] = json.loads((layout.state / "last-run.json").read_bytes())
    except (OSError, ValueError):
        result["last_run"] = None
    last = result["last_run"]
    age_seconds = None
    if isinstance(last, dict) and isinstance(last.get("finished_at"), str):
        try:
            finished = datetime.fromisoformat(last["finished_at"].replace("Z", "+00:00"))
            age_seconds = max(0, int((datetime.now(timezone.utc) - finished).total_seconds()))
        except ValueError:
            pass
    result["last_run_age_seconds"] = age_seconds
    result["health"] = ("unavailable" if current is None or "error" in result else
                        "stale" if max_age_hours is not None and
                        (age_seconds is None or age_seconds > max_age_hours * 3600) else
                        "degraded" if require_ok and (not isinstance(last, dict) or last.get("status") != "ok") else
                        "ok")
    return result


# --- scheduler configuration (printed, never installed) -----------------------

def _command(root, attack_domain):
    command = [sys.executable, "-m", "security_knowledge_core.sync", "run", "--root", str(Path(root).absolute())]
    if attack_domain != "enterprise":
        command += ["--attack-domain", attack_domain]
    return command


def launchd_plist(root, *, interval=86400, label="local.security-knowledge.sync", attack_domain="enterprise"):
    if type(interval) is not int or interval < 3600:
        raise ValueError("schedule interval must be at least one hour")
    state = Path(root).absolute() / "state"
    arguments = "\n".join(f"    <string>{escape(part)}</string>" for part in _command(root, attack_domain))
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{escape(label)}</string>
  <key>ProgramArguments</key>
  <array>
{arguments}
  </array>
  <key>StartInterval</key>
  <integer>{interval}</integer>
  <key>RunAtLoad</key>
  <false/>
  <key>ProcessType</key>
  <string>Background</string>
  <key>LowPriorityIO</key>
  <true/>
  <key>Nice</key>
  <integer>10</integer>
  <key>StandardOutPath</key>
  <string>{escape(str(state / "launchd.out.log"))}</string>
  <key>StandardErrorPath</key>
  <string>{escape(str(state / "launchd.err.log"))}</string>
</dict>
</plist>
"""


def cron_line(root, *, schedule="17 4 * * *", attack_domain="enterprise"):
    fields = schedule.split()
    if len(fields) != 5 or any(not field or any(c not in "0123456789*/,-" for c in field) for field in fields):
        raise ValueError("expected a five-field numeric cron schedule")
    log = Path(root).absolute() / "state" / "cron.log"
    command = " ".join(shlex.quote(part) for part in _command(root, attack_domain))
    return f"{' '.join(fields)} {command} >> {shlex.quote(str(log))} 2>&1\n"


def main(argv=None):
    parser = argparse.ArgumentParser(prog="security-knowledge sync", description=__doc__.split("\n", 1)[0])
    commands = parser.add_subparsers(dest="command", required=True)
    run_parser = commands.add_parser("run", help="refresh official snapshots once and publish a verified generation")
    run_parser.add_argument("--root", type=Path, required=True, help="operator-managed knowledge directory")
    run_parser.add_argument("--source", action="append", choices=REMOTE_SOURCES,
                            help="refresh only these sources (repeatable); the generation still includes all valid inputs")
    run_parser.add_argument("--offline", action="store_true", help="skip downloads; rebuild from local snapshots only")
    run_parser.add_argument("--attack-domain", choices=sorted(ATTACK_COLLECTIONS), default="enterprise")
    run_parser.add_argument("--allow-shrink", action="store_true",
                            help=f"accept a source that drops more than {int(SHRINK_LIMIT * 100)}%% of its records")
    run_parser.add_argument("--keep", type=int, default=DEFAULT_KEEP, help="generations to keep (minimum 2)")
    status_parser = commands.add_parser("status", help="show the active generation and last run")
    status_parser.add_argument("--root", type=Path, required=True)
    status_parser.add_argument("--verify", action="store_true", help="re-verify digests, manifests and indexes")
    status_parser.add_argument("--max-age-hours", type=float, help="fail health check when last run is older")
    status_parser.add_argument("--require-ok", action="store_true", help="fail health check after a partial or failed run")
    rollback_parser = commands.add_parser("rollback", help="switch current back to the verified previous generation")
    rollback_parser.add_argument("--root", type=Path, required=True)
    schedule_parser = commands.add_parser("schedule", help="print launchd or cron configuration; installs nothing")
    schedule_parser.add_argument("scheduler", choices=("launchd", "cron"))
    schedule_parser.add_argument("--root", type=Path, required=True)
    schedule_parser.add_argument("--attack-domain", choices=sorted(ATTACK_COLLECTIONS), default="enterprise")
    schedule_parser.add_argument("--interval", type=int, default=86400, help="launchd StartInterval seconds")
    schedule_parser.add_argument("--label", default="local.security-knowledge.sync", help="launchd label")
    schedule_parser.add_argument("--cron", default="17 4 * * *", help="cron schedule fields")
    args = parser.parse_args(argv)
    try:
        if args.command == "schedule":
            if args.scheduler == "launchd":
                sys.stdout.write(launchd_plist(args.root, interval=args.interval, label=args.label,
                                               attack_domain=args.attack_domain))
            else:
                sys.stdout.write(cron_line(args.root, schedule=args.cron, attack_domain=args.attack_domain))
            return 0
        if args.command == "status":
            result = status(args.root, verify=args.verify, max_age_hours=args.max_age_hours,
                            require_ok=args.require_ok)
            print(json.dumps(result, sort_keys=True, ensure_ascii=False))
            return 0 if result["health"] == "ok" else 2
        if args.command == "rollback":
            result = rollback(args.root)
        else:
            result = run(args.root, sources=args.source, offline=args.offline, attack_domain=args.attack_domain,
                         allow_shrink=args.allow_shrink, keep=args.keep)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(result, sort_keys=True, ensure_ascii=False))
    return {"ok": 0, "busy": 3}.get(result["status"], 2)


if __name__ == "__main__":
    raise SystemExit(main())
