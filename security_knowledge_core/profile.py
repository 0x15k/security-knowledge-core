"""Compose public vulnerability references without merging source verdicts."""
import argparse
import json
import re
from pathlib import Path

from . import epss, nvd
from .contracts import ReferenceQuery
from .cve import CveDirectoryProvider, vulnerability_references
from .cwe import CweSnapshotProvider
from .kev import CVE_PATTERN, KevProvider
from .osv_aliases import OsvAliasProvider

MAX_CWES = 256


def objects(value):
    return (item for item in value if isinstance(item, dict)) if isinstance(value, list) else ()


def weakness_ids(result):
    """Extract only structured CWE references, never infer them from prose."""
    cve, kev, nvd_result = (result[key] for key in ("cve", "kev", "nvd"))
    links = set()

    def add(value, source):
        if isinstance(value, str) and re.fullmatch(r"CWE-[1-9][0-9]{0,15}", value):
            links.add((value, source))
            if len(links) > MAX_CWES:
                raise ValueError("CWE relationship budget exceeded")

    if cve["status"] == "published":
        containers = cve["record"].get("containers", {})
        for container in [containers.get("cna"), *objects(containers.get("adp"))]:
            if isinstance(container, dict):
                for group in objects(container.get("problemTypes")):
                    for entry in objects(group.get("descriptions")):
                        add(entry.get("cweId"), "cve")
    if kev["status"] == "listed":
        values = kev["record"].get("cwes")
        if isinstance(values, list):
            for value in values:
                add(value, "kev")
    if nvd_result["status"] == "found":
        for group in objects(nvd_result["record"].get("weaknesses")):
            for entry in objects(group.get("description")):
                add(entry.get("value"), "nvd")
    return sorted(links)


def vulnerability_profile(identifier, *, cve, kev, cwe, online=False,
                          nvd_lookup=nvd.lookup, epss_lookup=epss.lookup, osv=None):
    if not isinstance(identifier, str) or not re.fullmatch(CVE_PATTERN, identifier):
        raise ValueError("expected CVE identifier")
    result = vulnerability_references(identifier, cve=cve, kev=kev)
    result["schema_version"] = "knowledge-vulnerability-profile/v1"
    for name, lookup in (("nvd", nvd_lookup), ("epss", epss_lookup)):
        result[name] = lookup(identifier) if online else {"status": "not_requested"}
    result["osv"] = osv.lookup(identifier) if osv is not None else {"status": "not_requested"}
    links = weakness_ids(result)
    result["cwe_relationships"] = [{"identifier": key, "source_id": source} for key, source in links]
    result["cwe"] = [cwe.lookup(ReferenceQuery(identifier=key)).model_dump(mode="json")
                     for key in sorted({key for key, _ in links})]
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("identifier")
    parser.add_argument("--cve-root", type=Path, required=True)
    parser.add_argument("--revision")
    parser.add_argument("--kev", type=Path, required=True)
    parser.add_argument("--cwe", type=Path)
    parser.add_argument("--osv-records", type=Path, help="Local array of public OSV records")
    parser.add_argument("--online", action="store_true", help="Query public CVE ID at NVD and FIRST")
    args = parser.parse_args(argv)
    try:
        result = vulnerability_profile(args.identifier,
            cve=CveDirectoryProvider(args.cve_root, revision=args.revision),
            kev=KevProvider(args.kev), cwe=CweSnapshotProvider(args.cwe), online=args.online,
            osv=OsvAliasProvider(args.osv_records) if args.osv_records else None)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(result, sort_keys=True, ensure_ascii=False))
    sources = [result[key] for key in ("cve", "kev", "nvd", "epss", "osv")] + result["cwe"]
    return 2 if any(source["status"] == "source_unavailable" for source in sources) else 0


if __name__ == "__main__":
    raise SystemExit(main())
