"""Offline WAL read/write baseline using the bundled public reference catalog."""
import argparse
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import platform
import sqlite3
from statistics import median
from tempfile import TemporaryDirectory
from threading import Barrier
from time import perf_counter

from security_knowledge_core.corpus import corpus_manifest
from security_knowledge_core.graph import SQLiteGraphStore
from security_knowledge_core.ingest import reference_loaders
from security_knowledge_core.registry import ReferenceConfig
from security_knowledge_core.search import SQLiteReferenceSearch


def summarize(samples):
    ordered = sorted(samples)
    return {"count": len(ordered), "p50_ms": round(median(ordered), 3),
            "p95_ms": round(ordered[(95 * len(ordered) + 99) // 100 - 1], 3),
            "max_ms": round(ordered[-1], 3)}


def run(readers, reads, writes):
    loaders = reference_loaders(ReferenceConfig())
    records = {source: list(load()) for source, load in loaders.items()}
    variants = [records["cwe"], [
        r.model_copy(update={"title": "Catalog benchmark: " + (r.title or r.identifier)})
        for r in records["cwe"]
    ]]
    expected = {corpus_manifest(rows)["sha256"]: next(
        r.title for r in rows if r.identifier == "CWE-79") for rows in variants}
    with TemporaryDirectory() as work:
        path = Path(work) / "catalog.db"
        store = SQLiteGraphStore(path)
        with closing(sqlite3.connect(path)) as conn:
            if conn.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
                raise RuntimeError("could not enable WAL")
        for source, rows in records.items():
            store.replace_source(source, rows)
        start = Barrier(readers + 1)

        def write():
            durations = []
            start.wait()
            for i in range(writes):
                now = perf_counter()
                store.replace_source("cwe", variants[i % 2])
                durations.append((perf_counter() - now) * 1_000)
            return durations

        def read():
            index = SQLiteReferenceSearch(path)
            start.wait()
            durations = []
            for _ in range(reads):
                now = perf_counter()
                result = index.search_with_manifest("CWE-79", source_id="cwe", limit=1)
                manifest = result["corpus_manifest"]
                durations.append((perf_counter() - now) * 1_000)
                if not result["hits"] or result["hits"][0]["record"]["identifier"] != "CWE-79":
                    raise RuntimeError("expected reference missing")
                identity = manifest["sha256"]
                if (identity not in expected or manifest["records"] != len(records["cwe"])
                        or result["hits"][0]["record"]["title"] != expected[identity]):
                    raise RuntimeError("hit and manifest were read from different generations")
            return durations

        with ThreadPoolExecutor(max_workers=readers + 1) as pool:
            worker = pool.submit(write)
            workers = [pool.submit(read) for _ in range(readers)]
            observations = [v for future in workers for v in future.result()]
            refreshes = worker.result()
    return {"platform": platform.platform(), "python": platform.python_version(),
            "sqlite": sqlite3.sqlite_version, "corpus": {k: len(v) for k, v in records.items()},
            "readers": readers, "reads_per_reader": reads, "source_replacements": writes,
            "fts_and_manifest": summarize(observations), "cwe_replacement": summarize(refreshes)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--readers", type=int, choices=range(1, 17), default=4)
    parser.add_argument("--reads", type=int, default=250)
    parser.add_argument("--writes", type=int, default=12)
    args = parser.parse_args()
    if not 1 <= args.reads <= 10_000 or not 1 <= args.writes <= 100:
        parser.error("reads must be 1–10000 and writes must be 1–100")
    print(json.dumps(run(args.readers, args.reads, args.writes), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
