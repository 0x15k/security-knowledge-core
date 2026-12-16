"""Read native CVE JSON 5 records from an explicitly selected local mirror."""
import hashlib
import json
import re
from pathlib import Path

from .kev import CVE_PATTERN, KevProvider

MAX_RECORD_BYTES = 4 * 1024 * 1024


def record_path(root, identifier):
    if not isinstance(identifier, str) or not re.fullmatch(CVE_PATTERN, identifier):
        raise ValueError("expected CVE identifier")
    _, year, sequence = identifier.split("-")
    return Path(root) / year / (sequence[:-3] + "xxx") / (identifier + ".json")


def parse_record(raw, identifier):
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_RECORD_BYTES:
        raise ValueError("invalid CVE record size")
    data = json.loads(raw)
    if not isinstance(data, dict) or data.get("dataType") != "CVE_RECORD":
        raise ValueError("invalid CVE record type")
    version = data.get("dataVersion")
    if not isinstance(version, str) or not re.fullmatch(r"5\.[0-9]+(?:\.[0-9]+)?", version):
        raise ValueError("unsupported CVE record version")
    metadata = data.get("cveMetadata")
    containers = data.get("containers")
    if not isinstance(metadata, dict) or metadata.get("cveId") != identifier:
        raise ValueError("CVE identity mismatch")
    if metadata.get("state") not in ("PUBLISHED", "REJECTED"):
        raise ValueError("unsupported CVE state")
    if not isinstance(containers, dict) or not isinstance(containers.get("cna"), dict):
        raise ValueError("missing CVE CNA container")
    return data


class CveDirectoryProvider:
    """A local cvelistV5 cves/ directory; no network or completeness claim."""

    def __init__(self, root, *, revision=None):
        self.root = Path(root)
        self.revision = revision

    def lookup(self, identifier):
        path = record_path(self.root, identifier)
        result = {"schema_version": "knowledge-cve/v1", "identifier": identifier,
                  "status": "source_unavailable", "source": None}
        if not self.root.is_dir():
            return result
        try:
            with path.open("rb") as stream:
                raw = stream.read(MAX_RECORD_BYTES + 1)
            data = parse_record(raw, identifier)
        except FileNotFoundError:
            result["status"] = "not_in_snapshot"
            return result
        except (OSError, ValueError, TypeError, RecursionError):
            return result
        result["status"] = data["cveMetadata"]["state"].lower()
        result["record"] = data
        result["source"] = {"name": "CVE Program", "uri": f"https://www.cve.org/CVERecord?id={identifier}",
                            "revision": self.revision, "data_version": data["dataVersion"],
                            "sha256": hashlib.sha256(raw).hexdigest()}
        return result


def vulnerability_references(identifier, *, cve, kev):
    """Keep independent source states; neither source establishes local impact."""
    return {"schema_version": "knowledge-vulnerability/v1", "identifier": identifier,
            "cve": cve.lookup(identifier), "kev": kev.lookup(identifier)}


def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("identifier")
    parser.add_argument("--cve-root", type=Path, required=True)
    parser.add_argument("--revision", help="Operator-supplied mirror revision")
    parser.add_argument("--kev", type=Path)
    args = parser.parse_args(argv)
    cve = CveDirectoryProvider(args.cve_root, revision=args.revision)
    try:
        result = (cve.lookup(args.identifier) if args.kev is None else
                  vulnerability_references(args.identifier, cve=cve, kev=KevProvider(args.kev)))
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(result, sort_keys=True, ensure_ascii=False))
    sources = [result] if args.kev is None else [result["cve"], result["kev"]]
    return 2 if any(source["status"] == "source_unavailable" for source in sources) else 0


if __name__ == "__main__":
    raise SystemExit(main())
