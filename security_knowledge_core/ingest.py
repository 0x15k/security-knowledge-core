"""Explicit offline import of reference projections into a GraphStore."""
import argparse
import json
from pathlib import Path

from .attack import load_bundle
from .capec import load_catalog
from .contracts import KnowledgeRecord, KnowledgeRelation, KnowledgeSource
from .cwe import common_names, load_snapshot
from .graph import GraphStore, SQLiteGraphStore
from .owasp import load_records
from .registry import ReferenceConfig


def cwe_records(path):
    data = load_snapshot(path)
    provenance, common = data["source"], common_names(data)
    source = KnowledgeSource(name="MITRE CWE", uri=provenance["uri"], revision=provenance["revision"],
                             snapshot_at=provenance["snapshot_at"], archive_sha256=provenance["sha256"])
    return (KnowledgeRecord(identifier=f"CWE-{key}", scope="public_reference", kind="weakness", title=title,
                            common_name=common.get(key),
                            uri=f"https://cwe.mitre.org/data/definitions/{key}.html", source=source)
            for key, title in data["names"].items())


def owasp_records(path):
    for record in load_records(path).values():
        # Lookup exposes incident links from both endpoints. The graph store
        # treats each supplied link as an assertion by that record, so publish
        # a documented directional edge only from its source endpoint.
        direct = tuple(link for link in record.relationships
                       if link.source_id == record.identifier)
        links = tuple(KnowledgeRelation(source_id=record.identifier, target_id=key, relation="maps_to_cwe")
                      for key in record.cwe_ids)
        yield record.model_copy(update={"relationships": direct + links})


def reference_loaders(config: ReferenceConfig, sources=None):
    """Select configured offline reference projections without loading data yet."""
    loaders = {"cwe": lambda: cwe_records(config.cwe_snapshot),
               "owasp": lambda: owasp_records(config.owasp_snapshot)}
    if config.capec_archive is not None:
        loaders["capec"] = lambda: load_catalog(config.capec_archive)[0].values()
    if config.attack_bundle is not None:
        loaders["attack"] = lambda: load_bundle(config.attack_bundle, config.attack_revision).values()
    selected = sorted(loaders if sources is None else set(sources))
    if not selected or any(key not in loaders for key in selected):
        raise ValueError("select only configured reference sources")
    return {key: loaders[key] for key in selected}


def ingest(store: GraphStore, config: ReferenceConfig, sources=None):
    results = []
    for key, load in reference_loaders(config, sources).items():
        try:
            count = store.replace_source(key, load())
            results.append({"source_id": key, "status": "imported", "records": count})
        except Exception as exc:
            results.append({"source_id": key, "status": "failed", "error_type": type(exc).__name__})
    failures = sum(item["status"] == "failed" for item in results)
    return {"schema_version": "knowledge-graph-ingest/v1",
            "status": "failed" if failures == len(results) else "partial" if failures else "ok",
            "results": results}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--source", action="append", choices=("cwe", "owasp", "capec", "attack"))
    parser.add_argument("--cwe-snapshot", type=Path)
    parser.add_argument("--owasp-snapshot", type=Path)
    parser.add_argument("--capec-archive", type=Path)
    parser.add_argument("--attack-bundle", type=Path)
    parser.add_argument("--attack-revision")
    args = parser.parse_args(argv)
    config = ReferenceConfig(cwe_snapshot=args.cwe_snapshot, owasp_snapshot=args.owasp_snapshot,
        capec_archive=args.capec_archive, attack_bundle=args.attack_bundle, attack_revision=args.attack_revision)
    try:
        result = ingest(SQLiteGraphStore(args.db), config, args.source)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "ok" else 2


if __name__ == "__main__":
    raise SystemExit(main())
