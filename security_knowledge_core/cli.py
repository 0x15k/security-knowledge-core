"""Thin CLI adapter for the public reference provider."""
import argparse
import json
from pathlib import Path

from pydantic import TypeAdapter
from .contracts import ReferenceQuery, ReferenceResult
from .registry import ReferenceConfig, build_registry


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("identifier", nargs="?")
    parser.add_argument("--snapshot", type=Path, help="CWE snapshot (existing option)")
    parser.add_argument("--owasp-snapshot", type=Path)
    parser.add_argument("--capec-archive", type=Path)
    parser.add_argument("--attack-bundle", type=Path)
    parser.add_argument("--attack-revision")
    parser.add_argument("--schema", action="store_true")
    args = parser.parse_args(argv)
    if args.schema:
        if args.identifier:
            parser.error("--schema does not take an identifier")
        result = {"request": ReferenceQuery.model_json_schema(),
                  "response": TypeAdapter(ReferenceResult).json_schema()}
    else:
        if not args.identifier:
            parser.error("identifier is required")
        try:
            query = ReferenceQuery(identifier=args.identifier)
        except ValueError:
            parser.error("invalid reference identifier")
        registry = build_registry(ReferenceConfig(cwe_snapshot=args.snapshot, owasp_snapshot=args.owasp_snapshot,
            capec_archive=args.capec_archive, attack_bundle=args.attack_bundle, attack_revision=args.attack_revision))
        result = registry.lookup(query).model_dump(mode="json")
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
