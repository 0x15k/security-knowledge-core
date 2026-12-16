"""Thin CLI adapter for the public reference provider."""
import argparse
import json
from pathlib import Path

from pydantic import TypeAdapter
from .contracts import ReferenceQuery, ReferenceResult
from .cwe import CweSnapshotProvider


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("identifier", nargs="?")
    parser.add_argument("--snapshot", type=Path)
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
        result = CweSnapshotProvider(args.snapshot).lookup(query).model_dump(mode="json")
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
