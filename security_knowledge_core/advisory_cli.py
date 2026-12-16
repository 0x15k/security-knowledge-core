"""Read-only discovery in explicitly selected local advisory metadata."""
import argparse
import json
from pathlib import Path
import sqlite3
import sys

from .advisory_semantic import AdvisorySemanticSearch
from .benchmark import LocalBgeEncoder
from .corpus import CorpusMismatchError
from .cve import CveDirectoryProvider
from .embedding_cache import SQLiteEmbeddingCache


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("query")
    parser.add_argument("--model-dir", required=True, type=Path, help="pre-provisioned local BGE artifacts")
    parser.add_argument("--cve-root", type=Path, help="local cvelistV5 cves directory")
    parser.add_argument("--cve-revision")
    parser.add_argument("--cve-id", action="append", default=[])
    parser.add_argument("--osv-json", action="append", type=Path, default=[])
    parser.add_argument("--cache", type=Path, help="separate optional local embedding cache")
    parser.add_argument("--source", choices=("cve", "osv"))
    parser.add_argument("--limit", type=int, default=10)
    args = parser.parse_args(argv)
    if not args.query.strip() or len(args.query) > 256 or not 1 <= args.limit <= 100:
        parser.error("query must contain 1–256 characters and limit must be 1–100")
    if not 1 <= len(args.cve_id) + len(args.osv_json) <= 5000:
        parser.error("select 1–5000 local advisory records")
    if args.cve_id and args.cve_root is None:
        parser.error("--cve-id requires --cve-root")
    if (args.source == "cve" and not args.cve_id) or (args.source == "osv" and not args.osv_json):
        parser.error("select at least one local record for the requested source")
    try:
        model = LocalBgeEncoder(args.model_dir)
        cve = CveDirectoryProvider(args.cve_root, revision=args.cve_revision) if args.cve_id else None
        cache = SQLiteEmbeddingCache(args.cache) if args.cache else None
        index = AdvisorySemanticSearch.from_snapshots(
            model, cve=cve, cve_ids=args.cve_id, osv_files=args.osv_json, cache=cache)
        result = index.search(args.query, source_id=args.source, limit=args.limit)
    except ImportError:
        print("advisory search: install Security Knowledge Core with the benchmark extra", file=sys.stderr)
        return 2
    except (OSError, ValueError, sqlite3.Error, CorpusMismatchError, RuntimeError):
        print("advisory search: check the selected snapshots, local model and cache", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=True, sort_keys=True, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
