"""Offline acceptance of the four public taxonomy projections over one graph."""
import argparse
from hashlib import sha256
from importlib.resources import files
import json
from pathlib import Path
import platform
import sqlite3
from tempfile import TemporaryDirectory
from time import perf_counter

from security_knowledge_core.attack import load_bundle
from security_knowledge_core.benchmark import LocalBgeEncoder
from security_knowledge_core.capec import load_catalog
from security_knowledge_core.embedding_cache import SQLiteEmbeddingCache
from security_knowledge_core.graph import SQLiteGraphStore
from security_knowledge_core.ingest import ingest
from security_knowledge_core.registry import ReferenceConfig
from security_knowledge_core.transport import build_read_service


def accept(capec, attack, attack_revision, model):
    capec_rows, _, capec_source = load_catalog(capec)
    attack_rows = load_bundle(attack, attack_revision)
    if any(row.statement is not None for row in (*capec_rows.values(), *attack_rows.values())):
        raise RuntimeError("taxonomy projection unexpectedly contains narrative text")
    examples = {"capec": min(capec_rows), "attack": min(attack_rows),
                "cwe": "CWE-79", "owasp": "MASWE-0119"}
    config = ReferenceConfig(capec_archive=capec, attack_bundle=attack, attack_revision=attack_revision)
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        db = root / "graph.db"
        start = perf_counter()
        imported = ingest(SQLiteGraphStore(db), config)
        ingest_seconds = perf_counter() - start
        if imported["status"] != "ok":
            raise RuntimeError(f"taxonomy import failed: {imported}")
        counts = {row["source_id"]: row["records"] for row in imported["results"]}
        if counts["capec"] != len(capec_rows) or counts["attack"] != len(attack_rows):
            raise RuntimeError("partial taxonomy import")
        cache = SQLiteEmbeddingCache(root / "vectors.db")
        start = perf_counter()
        service = build_read_service(db, embedding_provider=model, embedding_cache=cache)
        cold_seconds = perf_counter() - start
        start = perf_counter()
        service = build_read_service(db, embedding_provider=model, embedding_cache=cache)
        warm_seconds = perf_counter() - start
        for source, identifier in examples.items():
            found = service.lookup(identifier)
            if found["status"] != "found":
                raise RuntimeError(f"expected exact lookup for {source}")
            provenance = found["record"]["source"]
            if not provenance["revision"] or (source != "owasp" and not provenance["archive_sha256"]):
                raise RuntimeError(f"expected provenance for {source}")
            for mode in ("lexical", "semantic", "hybrid"):
                hits = service.search(identifier, mode=mode, source_id=source, limit=5)["hits"]
                if not hits or any(service.lookup(hit["record"]["identifier"])["record"] != hit["record"]
                                   for hit in hits):
                    raise RuntimeError(f"lookup and {mode} disagree for {source}")
                if mode == "lexical" and found["record"] not in [hit["record"] for hit in hits]:
                    raise RuntimeError(f"exact ID absent from lexical results for {source}")
    data = files("security_knowledge_core").joinpath("data")
    bundled = {name: sha256(data.joinpath(name).read_bytes()).hexdigest()
               for name in ("cwe_names.json", "owasp_mas.json")}
    return {"counts": counts, "bundled_snapshot_hashes": bundled, "provenance": {
                "capec": capec_source.model_dump(mode="json"),
                "attack": next(iter(attack_rows.values())).source.model_dump(mode="json")},
            "model_id": model.model_id, "model_artifacts": model.artifacts,
            "checks": len(examples) * 3, "ingest_seconds": round(ingest_seconds, 3),
            "cold_seconds": round(cold_seconds, 3), "warm_seconds": round(warm_seconds, 3),
            "python": platform.python_version(), "sqlite": sqlite3.sqlite_version}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capec", type=Path, required=True)
    parser.add_argument("--attack", type=Path, required=True)
    parser.add_argument("--attack-revision", required=True)
    parser.add_argument("--model-dir", type=Path, required=True)
    args = parser.parse_args()
    result = accept(args.capec, args.attack, args.attack_revision, LocalBgeEncoder(args.model_dir))
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
