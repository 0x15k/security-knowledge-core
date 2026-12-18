"""Refresh a coherent OWASP MAS snapshot from the primary repositories."""
import json
from pathlib import Path
import re

from .owasp import load_records
from .owasp_official import ARCHIVE_LIMITS, SHA, build_projection
from .refresh_taxonomy import download, version_key
from .snapshot_io import _publication_lock, publish_locked

API = "https://api.github.com/repos/OWASP/"
MAX_API_BYTES = 1024 * 1024


def _get_json(url, fetch):
    raw = fetch(url, MAX_API_BYTES, "application/vnd.github+json")
    if len(raw) > MAX_API_BYTES:
        raise ValueError("oversized OWASP discovery response")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("invalid OWASP discovery response")
    return value


def discover(fetch=download):
    """Resolve releases and the MASTG website source to immutable commits."""
    refs = {}
    for repo in ("masvs", "maswe", "mastg"):
        version = None
        if repo == "mastg":
            target = "master"
        else:
            release = _get_json(API + repo + "/releases/latest", fetch)
            version = release.get("tag_name")
            if not isinstance(version, str) or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", version):
                raise ValueError("unexpected OWASP release tag")
            version_key(version[1:])
            target = version
        commit = _get_json(API + repo + "/commits/" + target, fetch)
        revision = commit.get("sha")
        date = commit.get("commit", {}).get("committer", {}).get("date")
        if not isinstance(revision, str) or not SHA.fullmatch(revision) or not isinstance(date, str):
            raise ValueError("invalid OWASP commit metadata")
        refs[repo] = {"sha": revision, "version": version, "date": date}
    if version_key(refs["maswe"]["version"][1:]) < (1, 0, 0):
        raise ValueError("MASWE beta revisions are not accepted")
    return refs


def _read_valid(path):
    raw = Path(path).read_bytes()
    data = json.loads(raw)
    if data.get("schema") != "owasp-mas-public/v2":
        raise ValueError("not an official OWASP projection")
    load_records(path)
    return raw


def _current(path):
    try:
        raw = _read_valid(path)
        return json.loads(raw)
    except (FileNotFoundError, ValueError, KeyError, TypeError, RecursionError):
        return None


def refresh_owasp(output: Path, *, fetch=download):
    """Avoid archive downloads when revisions are unchanged; publish atomically."""
    output = Path(output)
    refs = discover(fetch)
    current = _current(output)
    if current is not None:
        sources = current["meta"]["sources"]
        for repo in ("masvs", "maswe"):
            old_version = sources[repo].get("version")
            if old_version and version_key(refs[repo]["version"][1:]) < version_key(old_version[1:]):
                raise ValueError("refusing OWASP release downgrade")
        old_date = sources["mastg"].get("committed_at")
        if old_date and refs["mastg"]["date"] < old_date:
            raise ValueError("refusing MASTG commit downgrade")
        if all(sources[repo]["ref"] == refs[repo]["sha"] for repo in refs):
            return {"schema_version": "knowledge-refresh/v1", "status": "unchanged",
                    "source": sources, "entries": len(current["nodes"])}
    archives = {}
    for repo, ref in refs.items():
        url = f"https://codeload.github.com/OWASP/{repo}/zip/{ref['sha']}"
        archives[repo] = fetch(url, ARCHIVE_LIMITS[repo], "application/zip")
        if len(archives[repo]) > ARCHIVE_LIMITS[repo]:
            raise ValueError("oversized OWASP archive")
    projection = build_projection(archives, refs)
    raw = (json.dumps(projection, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
    output.parent.mkdir(parents=True, exist_ok=True)
    with _publication_lock(output):
        changed = publish_locked(raw, output, _read_valid)
    return {"schema_version": "knowledge-refresh/v1", "status": "updated" if changed else "unchanged",
            "source": projection["meta"]["sources"], "entries": len(projection["nodes"])}
