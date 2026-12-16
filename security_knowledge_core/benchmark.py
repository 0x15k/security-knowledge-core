"""Reproducible retrieval measurements over bundled public references."""
import argparse
from dataclasses import asdict, dataclass
from hashlib import sha256
from importlib.metadata import version
from importlib.resources import files
import json
from math import ceil
from pathlib import Path
import platform
import sqlite3
from statistics import mean, median
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from .embedding_cache import SQLiteEmbeddingCache
from .graph import SQLiteGraphStore
from .ingest import ingest
from .registry import ReferenceConfig
from .search import SQLiteReferenceSearch
from .semantic import HybridReferenceSearch, SemanticReferenceSearch


@dataclass(frozen=True)
class Judgment:
    query: str
    source_id: str
    relevant: tuple[str, ...]


# Deliberately small editorial smoke set, not a comprehensive relevance dataset.
JUDGMENTS = (
    Judgment("validate untrusted input before accepting it", "cwe", ("CWE-20",)),
    Judgment("a user can access resources reserved for another role", "cwe", ("CWE-284",)),
    Judgment("credentials embedded directly in application source code", "cwe", ("CWE-798",)),
    Judgment("incorrect verification of the remote server certificate", "cwe", ("CWE-295",)),
    Judgment("protected data disclosed to someone without permission", "cwe", ("CWE-200",)),
    Judgment("allocation of resources without limits", "cwe", ("CWE-770", "CWE-400")),
    Judgment("missing permission check before an operation", "cwe", ("CWE-862",)),
    Judgment("unsafe application exported activities", "owasp", ("MASWE-0119",)),
    Judgment("CWE-79", "cwe", ("CWE-79",)),
    Judgment("MASWE-0119", "owasp", ("MASWE-0119",)),
)


def evaluate(searches, cases, *, k=10, repeats=3):
    cases = tuple(cases)
    if not searches or not cases or any(not c.relevant for c in cases):
        raise ValueError("benchmark requires search modes and labeled cases")
    if type(k) is not int or not 1 <= k <= 100 or type(repeats) is not int or not 1 <= repeats <= 20:
        raise ValueError("invalid benchmark limits")
    modes = {}
    for name, search in searches.items():
        times = []
        observations = []
        for case in cases:
            first = None
            for _ in range(repeats):
                stamp = perf_counter_ns()
                result = search.search(case.query, source_id=case.source_id, limit=k)
                times.append((perf_counter_ns() - stamp) / 1_000_000)
                ids = tuple(row["record"]["identifier"] for row in result["hits"][:k])
                if first is None:
                    first = ids
                elif ids != first:
                    raise ValueError("search order changed across timed repetitions")
            relevant = set(case.relevant)
            rank = next((n for n, item in enumerate(first, 1) if item in relevant), None)
            observations.append({"query": case.query, "relevant": sorted(relevant), "ids": first,
                                 "first_relevant_rank": rank,
                                 "recall_at_k": len(set(first) & relevant) / len(relevant)})
        modes[name] = {"mrr_at_k": mean(1 / x["first_relevant_rank"] if x["first_relevant_rank"]
                                         else 0 for x in observations),
                       "hit_rate_at_k": mean(x["first_relevant_rank"] is not None for x in observations),
                       "recall_at_k": mean(x["recall_at_k"] for x in observations),
                       "p50_ms": median(times), "p95_ms": sorted(times)[ceil(0.95 * len(times)) - 1],
                       "samples": len(times), "queries": observations}
    return {"schema_version": "knowledge-search-benchmark/v1", "k": k, "repeats": repeats,
            "judgments_sha256": sha256(json.dumps([asdict(c) for c in cases],
                                                  sort_keys=True).encode()).hexdigest(), "modes": modes}


class LocalBgeEncoder:
    """Explicit opt-in to pre-provisioned Qdrant BGE-small ONNX model files."""

    dimensions = 384

    def __init__(self, directory):
        from fastembed import TextEmbedding
        root = Path(directory).resolve(strict=True)
        names = ("model_optimized.onnx", "tokenizer.json", "tokenizer_config.json",
                 "special_tokens_map.json", "config.json", "ort_config.json", "vocab.txt")
        digests = {}
        for name in names:
            with (root / name).open("rb") as stream:
                digest = sha256()
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(block)
            digests[name] = digest.hexdigest()
        self.artifacts = digests
        self.model_id = "bge-small-en-v1.5:" + sha256(json.dumps(
            {"files": digests, "fastembed": version("fastembed"), "runtime": version("onnxruntime")},
            sort_keys=True).encode()).hexdigest()
        self._encoder = TextEmbedding("BAAI/bge-small-en-v1.5", threads=2, cuda=False,
                                      providers=["CPUExecutionProvider"], specific_model_path=str(root),
                                      local_files_only=True)

    def embed(self, texts):
        return (vector.tolist() for vector in self._encoder.embed(texts))


def run_bundled(provider, *, k=10, repeats=3):
    data = files("security_knowledge_core").joinpath("data")
    snapshots = {name: sha256(data.joinpath(name).read_bytes()).hexdigest()
                 for name in ("cwe_names.json", "owasp_mas.json")}
    with TemporaryDirectory() as directory:
        root = Path(directory)
        path = root / "references.db"
        imported = ingest(SQLiteGraphStore(path), ReferenceConfig())
        if imported["status"] != "ok":
            raise RuntimeError("bundled corpus failed ingestion")
        cache = SQLiteEmbeddingCache(root / "embeddings.db")
        start = perf_counter_ns()
        SemanticReferenceSearch.from_bundled(provider, cache=cache)
        cold_ms = (perf_counter_ns() - start) / 1_000_000
        start = perf_counter_ns()
        semantic = SemanticReferenceSearch.from_bundled(provider, cache=cache)
        warm_ms = (perf_counter_ns() - start) / 1_000_000
        lexical = SQLiteReferenceSearch(path)
        hybrid = HybridReferenceSearch(lexical, semantic)
        for case in JUDGMENTS:
            if not set(case.relevant) <= semantic.sources(case.source_id).keys():
                raise RuntimeError("benchmark labels not in the installed corpus")
        modes = {"lexical": lexical, "semantic": semantic, "hybrid": hybrid}
        for search in modes.values():
            search.search("input validation", source_id="cwe", limit=k)
        report = evaluate(modes, JUDGMENTS, k=k, repeats=repeats)
    report.update({"model_id": provider.model_id, "snapshots": snapshots, "corpus": imported["results"],
                   "cold_index_ms": cold_ms, "warm_index_ms": warm_ms,
                   "python": platform.python_version(), "platform": platform.platform(),
                   "sqlite": sqlite3.sqlite_version})
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model-dir", required=True, type=Path)
    parser.add_argument("--k", type=int, default=10)
    parser.add_argument("--repeats", type=int, default=3)
    args = parser.parse_args(argv)
    if not 1 <= args.k <= 100 or not 1 <= args.repeats <= 20:
        parser.error("k must be 1–100 and repeats must be 1–20")
    provider = LocalBgeEncoder(args.model_dir)
    report = run_bundled(provider, k=args.k, repeats=args.repeats)
    report["model_files"] = provider.artifacts
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
