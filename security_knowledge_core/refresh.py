"""Run selected public-source refresh providers once, for an external scheduler."""
import argparse
import json
from pathlib import Path

from .discover_cwe import refresh_latest
from .kev import refresh_kev


def cwe_refresh(root: Path):
    return refresh_latest(root / "cwe.json")


def kev_refresh(root: Path):
    return refresh_kev(root / "kev.json")


PROVIDERS = {"cwe": cwe_refresh, "kev": kev_refresh}


def run_refresh(root: Path, sources=None, *, providers=None):
    registry = PROVIDERS if providers is None else providers
    selected = sorted(registry if sources is None else set(sources))
    if not selected or any(source not in registry for source in selected):
        raise ValueError("select at least one registered source; unknown sources are not allowed")
    results = []
    for source in selected:
        try:
            result = registry[source](root)
            if not isinstance(result, dict) or result.get("schema_version") != "knowledge-refresh/v1":
                raise ValueError("incompatible refresh response")
            if result.get("status") not in ("updated", "unchanged"):
                raise ValueError("unexpected refresh status")
            results.append({"source_id": source, "status": result["status"], "result": result})
        except Exception as exc:
            # Isolate provider failures; never report a failed refresh as successful.
            results.append({"source_id": source, "status": "failed",
                            "error_type": type(exc).__name__})
    failed = sum(item["status"] == "failed" for item in results)
    return {"schema_version": "knowledge-refresh-run/v1",
            "status": "failed" if failed == len(results) else "partial" if failed else "ok",
            "results": results}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True,
                        help="Directory for operator-managed public snapshots")
    parser.add_argument("--source", choices=sorted(PROVIDERS), action="append",
                        help="Repeat to select sources; defaults to all registered sources")
    args = parser.parse_args(argv)
    result = run_refresh(args.root, args.source)
    print(json.dumps(result, sort_keys=True, ensure_ascii=False))
    return 0 if result["status"] == "ok" else 2


if __name__ == "__main__":
    raise SystemExit(main())
