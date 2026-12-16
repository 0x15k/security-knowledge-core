"""Offline real-model benchmark on hash-pinned public CVE and OSV samples."""
import argparse
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import platform
import re
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter

from security_knowledge_core.advisory_semantic import AdvisorySemanticSearch
from security_knowledge_core.benchmark import LocalBgeEncoder
from security_knowledge_core.cve import CveDirectoryProvider, MAX_RECORD_BYTES, record_path
from security_knowledge_core.embedding_cache import SQLiteEmbeddingCache


def _tokens(value):
    return set(re.findall(r"[a-z0-9]+", value.casefold()))


def run(manifest, cve_root, osv_dir, model, repeats):
    encoder = LocalBgeEncoder(model)
    if encoder.artifacts != manifest["model_artifacts"]:
        raise ValueError("local model artifact hashes differ")
    cve_ids, osv_files = [], []
    for record in manifest["records"]:
        ident = record["id"]
        if record["source_id"] == "cve":
            path = record_path(cve_root, ident)
            cve_ids.append(ident)
        elif record["source_id"] == "osv" and re.fullmatch(r"[A-Za-z0-9_-]+", ident):
            path = osv_dir / (ident + ".json")
            osv_files.append(path)
        else:
            raise ValueError("unknown sample source or invalid identifier")
        with path.open("rb") as stream:
            raw = stream.read(MAX_RECORD_BYTES + 1)
        if len(raw) > MAX_RECORD_BYTES or sha256(raw).hexdigest() != record["sha256"]:
            raise ValueError(f"sample hash differs: {ident}")
    cve = CveDirectoryProvider(cve_root, revision=manifest["cve_revision"])
    with TemporaryDirectory() as tmp:
        cache = SQLiteEmbeddingCache(Path(tmp) / "advisories.db")
        def build():
            return AdvisorySemanticSearch.from_snapshots(encoder, cve=cve, cve_ids=cve_ids,
                                                         osv_files=osv_files, cache=cache)
        start = perf_counter()
        build()
        cold = (perf_counter() - start) * 1_000
        start = perf_counter()
        index = build()
        warm = (perf_counter() - start) * 1_000
        all_hits = index.search("package advisory", limit=len(manifest["records"]))["hits"]
        advisories = [hit["advisory"] for hit in all_hits]
        observations, times = {}, []
        k = 3
        for case in manifest["judgments"]:
            q = case["query"]
            expected = case["expected"]
            query_tokens = _tokens(q)
            lexical = []
            for a in advisories:
                overlap = len(query_tokens & _tokens(" ".join([a["id"], *a["package_terms"]])))
                if overlap:
                    lexical.append((-overlap, a["source_id"], a["id"]))
            lexical_ids = [(src, ident) for _, src, ident in sorted(lexical)[:k]]
            for _ in range(repeats):
                start = perf_counter()
                hits = index.search(q, limit=k)["hits"]
                times.append((perf_counter() - start) * 1_000)
                order = [(h["advisory"]["source_id"], h["advisory"]["id"]) for h in hits]
                previous = observations.get(q)
                if previous is not None and previous["semantic_top3"] != order:
                    raise RuntimeError("non-repeatable ranking")
                observations[q] = {"semantic_top3": order, "lexical_top3": lexical_ids,
                    "semantic_rank": order.index(tuple(expected)) + 1 if tuple(expected) in order else None,
                    "lexical_rank": lexical_ids.index(tuple(expected)) + 1 if tuple(expected) in lexical_ids else None}
        def metrics(key):
            ranks = [row[key] for row in observations.values()]
            return {"recall_at_3": sum(r is not None for r in ranks) / len(ranks),
                    "mrr_at_3": sum(1 / r for r in ranks if r) / len(ranks)}
    return {"count": len(advisories), "queries": len(observations), "repeats": repeats,
            "model_id": encoder.model_id, "python": platform.python_version(),
            "fastembed": version("fastembed"), "onnxruntime": version("onnxruntime"),
            "cold_ms": round(cold, 3), "warm_ms": round(warm, 3),
            "semantic_p50_ms": round(median(times), 3), "semantic": metrics("semantic_rank"),
            "token_overlap": metrics("lexical_rank"), "observations": observations}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--manifest", type=Path, required=True)
    p.add_argument("--cve-root", type=Path, required=True)
    p.add_argument("--osv-dir", type=Path, required=True)
    p.add_argument("--model-dir", type=Path, required=True)
    p.add_argument("--repeats", type=int, choices=range(1, 11), default=3)
    a = p.parse_args()
    print(json.dumps(run(json.loads(a.manifest.read_text()), a.cve_root, a.osv_dir,
                         a.model_dir, a.repeats), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
