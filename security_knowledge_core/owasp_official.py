"""Build an OWASP MAS reference snapshot from official repository archives.

Only source front matter and MASVS control text are projected. No downstream
product graph, identifier guess, or semantic similarity is an input.
"""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
from zipfile import BadZipFile, ZipFile


SHA = re.compile(r"[0-9a-f]{40}\Z")
MASVS_ID = re.compile(r"MASVS-[A-Z]+-[0-9]+\Z")
MASWE_ID = re.compile(r"MASWE-[0-9]{4}\Z")
MASTG_ID = re.compile(r"MASTG-(?:TEST|BEST|DEMO)-[0-9]{4}\Z")
FILE_LIMIT = 256 * 1024
ARCHIVE_LIMITS = {"masvs": 8 * 1024 * 1024, "maswe": 8 * 1024 * 1024,
                  "mastg": 90 * 1024 * 1024}
LICENSE = {"name": "CC BY-SA 4.0", "uri": "https://creativecommons.org/licenses/by-sa/4.0/"}


def _yaml(raw):
    try:
        import yaml
    except ImportError as exc:
        raise RuntimeError("install security-knowledge-core[sync] to parse official OWASP sources") from exc
    if not raw.startswith("---\n") or "\n---\n" not in raw[4:]:
        raise ValueError("missing OWASP front matter")
    data = yaml.safe_load(raw[4:].split("\n---\n", 1)[0])
    if not isinstance(data, dict):
        raise ValueError("invalid OWASP front matter")
    return data


def _values(value):
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return tuple(value)
    raise ValueError("invalid OWASP reference list")


def _documents(raw, repo, revision, pattern):
    if not SHA.fullmatch(revision) or len(raw) > ARCHIVE_LIMITS[repo]:
        raise ValueError("invalid OWASP archive revision or size")
    prefix = f"{repo}-{revision}/"
    try:
        with ZipFile(BytesIO(raw)) as archive:
            if any(not item.filename.startswith(prefix) for item in archive.infolist()):
                raise ValueError("OWASP archive prefix mismatch")
            result = {}
            for item in archive.infolist():
                path = item.filename[len(prefix):]
                if not pattern.fullmatch(path):
                    continue
                if item.file_size > FILE_LIMIT or path in result:
                    raise ValueError("oversized or duplicate OWASP document")
                payload = archive.read(item)
                if len(payload) > FILE_LIMIT:
                    raise ValueError("oversized OWASP document")
                result[path] = payload.decode("utf-8")
            return result
    except (BadZipFile, UnicodeError, RuntimeError) as exc:
        raise ValueError("invalid OWASP archive") from exc


def _source(refs, repo, raw):
    ref = refs[repo]
    revision = ref["sha"]
    if not SHA.fullmatch(revision):
        raise ValueError("invalid OWASP commit")
    return {"repo": f"https://github.com/OWASP/{repo}", "ref": revision,
            "version": ref.get("version"), "committed_at": ref.get("date"),
            "archive_sha256": sha256(raw).hexdigest(),
            "archive_uri": f"https://codeload.github.com/OWASP/{repo}/zip/{revision}",
            "license": LICENSE}


def build_projection(archives, refs, *, generated_at=None):
    """Project three compatible, pinned official archives to the public graph."""
    if set(archives) != {"masvs", "maswe", "mastg"} or set(refs) != set(archives):
        raise ValueError("expected MASVS, MASWE and MASTG official archives")
    maswe_version = refs["maswe"].get("version")
    if (not isinstance(maswe_version, str)
            or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", maswe_version)
            or tuple(map(int, maswe_version[1:].split("."))) < (1, 0, 0)):
        raise ValueError("stable MASWE v1 or later is required")
    masvs = _documents(archives["masvs"], "masvs", refs["masvs"]["sha"],
                       re.compile(r"controls/MASVS-[A-Z]+-[0-9]+\.md"))
    maswe = _documents(archives["maswe"], "maswe", refs["maswe"]["sha"],
                       re.compile(r"weaknesses/MASVS-[A-Z]+/MASWE-[0-9]{4}\.md"))
    mastg = _documents(archives["mastg"], "mastg", refs["mastg"]["sha"],
                       re.compile(r"(?:tests|tests-beta|demos)/.+/MASTG-(?:TEST|DEMO)-[0-9]{4}\.md|best-practices/MASTG-BEST-[0-9]{4}\.md"))
    if len(masvs) != 24 or len(maswe) < 78 or len(mastg) < 500:
        raise ValueError("incomplete official OWASP archive set")
    nodes, edges = {}, set()

    def add(identifier, repo, path, **fields):
        if identifier in nodes:
            raise ValueError("duplicate OWASP identifier")
        nodes[identifier] = {"source": "OWASP/" + repo,
                             "url": f"https://github.com/OWASP/{repo}/blob/{refs[repo]['sha']}/{path}",
                             **{key: value for key, value in fields.items() if value is not None}}

    def link(source, target, relation):
        edges.add((source, target, relation))

    for path, raw in sorted(masvs.items()):
        identifier = Path(path).stem
        if not MASVS_ID.fullmatch(identifier) or not raw.startswith("# " + identifier + "\n") or "## Control\n" not in raw:
            raise ValueError("invalid MASVS control")
        title = raw.split("## Control\n", 1)[1].strip().splitlines()[0].strip()
        if not title:
            raise ValueError("empty MASVS control")
        add(identifier, "masvs", path, kind="masvs_control", title=title,
            category=identifier.rsplit("-", 1)[0])

    for path, raw in sorted(maswe.items()):
        data = _yaml(raw)
        identifier = Path(path).stem
        if data.get("id") != identifier or not MASWE_ID.fullmatch(identifier):
            raise ValueError("invalid MASWE identity")
        mappings = data.get("mappings")
        if not isinstance(mappings, dict):
            raise ValueError("missing MASWE mappings")
        controls = _values(mappings.get("masvs-v2"))
        if not controls:
            raise ValueError("MASWE without control mapping")
        cwes = tuple("CWE-" + str(value) for value in mappings.get("cwe", ())
                     if isinstance(value, int) and value > 0)
        platforms = _values(data.get("platform"))
        add(identifier, "maswe", path, kind="maswe", title=data.get("title"),
            category=path.split("/")[1], platforms=list(platforms),
            statement=data.get("requirement"), status="current", cwe=list(cwes),
            alias=data.get("alias"), profiles=list(_values(data.get("profiles"))))
        for control in controls:
            if not MASVS_ID.fullmatch(control):
                raise ValueError("invalid MASWE control mapping")
            link(identifier, control, "maps_to_control")

    for path, raw in sorted(mastg.items()):
        data = _yaml(raw)
        identifier = Path(path).stem
        if data.get("id", identifier) != identifier or not MASTG_ID.fullmatch(identifier):
            raise ValueError("invalid MASTG identity")
        kind = {"TEST": "test", "BEST": "best", "DEMO": "demo"}[identifier.split("-")[1]]
        category = next((part for part in path.split("/") if part.startswith("MASVS-")), None)
        platform = data.get("platform")
        if not isinstance(platform, str) or not isinstance(data.get("title"), str):
            raise ValueError("invalid MASTG metadata")
        add(identifier, "mastg", path, kind=kind, title=data["title"],
            category=category, platform=platform, status=data.get("status", "current"),
            alias=data.get("alias"), profiles=list(_values(data.get("profiles"))),
            types=list(_values(data.get("type"))),
            generation=("v2" if path.startswith("tests-beta/") else "v1-deprecated") if kind == "test" else None)
        if kind == "test":
            for weakness in _values(data.get("maswe")):
                if not MASWE_ID.fullmatch(weakness):
                    raise ValueError("invalid MASTG weakness")
                link(identifier, weakness, "evaluates")
            for control in _values(data.get("masvs_v2_id")):
                if not MASVS_ID.fullmatch(control):
                    raise ValueError("invalid direct MASTG control mapping")
                link(identifier, control, "maps_to_control")
            for best in _values(data.get("best-practices")):
                link(identifier, best, "references_best_practice")
            for replacement in _values(data.get("covered_by")):
                link(identifier, replacement, "covered_by")
        elif kind == "demo":
            for test in _values(data.get("test")):
                link(identifier, test, "demonstrates")

    if any(source not in nodes or target not in nodes for source, target, _ in edges):
        raise ValueError("OWASP relationship endpoint absent from compatible archives")
    if not any(relation == "maps_to_control" and source.startswith("MASTG-TEST-")
               for source, _, relation in edges):
        raise ValueError("direct legacy MASTG control mappings missing")
    moment = generated_at or datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    return {"schema": "owasp-mas-public/v2", "meta": {"generated_at": moment,
            "sources": {repo: _source(refs, repo, archives[repo]) for repo in sorted(archives)}},
            "nodes": nodes,
            "edges": [{"from": source, "to": target, "rel": relation}
                      for source, target, relation in sorted(edges)]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for repo in ("masvs", "maswe", "mastg"):
        parser.add_argument("--" + repo + "-archive", type=Path, required=True)
        parser.add_argument("--" + repo + "-sha", required=True)
        parser.add_argument("--" + repo + "-date")
    parser.add_argument("--masvs-version", default="v2.1.0")
    parser.add_argument("--maswe-version", default="v1.0.0")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    archives = {repo: getattr(args, repo + "_archive").read_bytes() for repo in ("masvs", "maswe", "mastg")}
    refs = {repo: {"sha": getattr(args, repo + "_sha"),
                   "version": getattr(args, repo + "_version", None),
                   "date": getattr(args, repo + "_date")} for repo in archives}
    projection = build_projection(archives, refs)
    args.output.write_text(json.dumps(projection, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n")
    print(json.dumps({"nodes": len(projection["nodes"]), "edges": len(projection["edges"]),
                      "output": str(args.output)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
