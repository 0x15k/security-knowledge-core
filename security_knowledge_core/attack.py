"""Offline ATT&CK technique projection from a selected STIX 2.1 bundle."""
import hashlib
import json
from pathlib import Path
import re

from .contracts import KnowledgeRecord, KnowledgeRelation, KnowledgeSource, ReferenceFound, ReferenceMiss

MAX_BYTES = 128 * 1024 * 1024
ATTACK_ID = r"T[0-9]{4}(?:\.[0-9]{3})?"
SOURCES = {"mitre-attack", "mitre-mobile-attack", "mitre-ics-attack"}


def reference_id(native):
    if not isinstance(native, str) or not re.fullmatch(ATTACK_ID, native):
        raise ValueError("invalid ATT&CK technique identifier")
    return "ATTACK-" + native.replace(".", "-")


def load_bundle(path, revision=None):
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("ATT&CK bundle exceeds size limit")
    bundle = json.loads(raw)
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise ValueError("invalid STIX bundle")
    objects = bundle["objects"]
    techniques, by_stix, edges = {}, {}, {}
    source = KnowledgeSource(name="MITRE ATT&CK", uri="https://github.com/mitre-attack/attack-stix-data",
                             revision=revision, archive_sha256=hashlib.sha256(raw).hexdigest())
    for obj in objects:
        if not isinstance(obj, dict):
            raise ValueError("invalid STIX object")
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("spec_version") != "2.1":
            raise ValueError("expected STIX 2.1 attack pattern")
        refs = obj.get("external_references", [])
        if not isinstance(refs, list):
            raise ValueError("invalid STIX external references")
        ids = {reference_id(ref.get("external_id")) for ref in refs if isinstance(ref, dict)
               and ref.get("source_name") in SOURCES and isinstance(ref.get("external_id"), str)
               and re.fullmatch(ATTACK_ID, ref["external_id"])}
        if not ids:
            continue
        if len(ids) != 1:
            raise ValueError("ambiguous ATT&CK technique identity")
        identifier = ids.pop()
        stix_id, title = obj.get("id"), obj.get("name")
        if not isinstance(stix_id, str) or not stix_id.startswith("attack-pattern--") or not isinstance(title, str) or not title.strip():
            raise ValueError("invalid ATT&CK technique")
        if identifier in techniques or stix_id in by_stix:
            raise ValueError("duplicate ATT&CK technique")
        platforms = obj.get("x_mitre_platforms", [])
        if not isinstance(platforms, list) or any(not isinstance(p, str) for p in platforms):
            raise ValueError("invalid ATT&CK platforms")
        native = identifier.removeprefix("ATTACK-").replace("-", ".")
        status = "revoked" if obj.get("revoked") is True else "deprecated" if obj.get("x_mitre_deprecated") is True else "active"
        techniques[identifier] = KnowledgeRecord(identifier=identifier, scope="public_reference", kind="attack_technique",
            title=title, platforms=tuple(platforms), lifecycle_status=status,
            uri="https://attack.mitre.org/techniques/" + native.replace(".", "/") + "/", source=source)
        by_stix[stix_id] = identifier
    if not techniques:
        raise ValueError("empty ATT&CK technique catalog")
    for obj in objects:
        if obj.get("type") != "relationship" or obj.get("relationship_type") != "subtechnique-of" or obj.get("revoked") is True or obj.get("x_mitre_deprecated") is True:
            continue
        child = by_stix.get(obj.get("source_ref"))
        parent = by_stix.get(obj.get("target_ref"))
        if child and parent and child != parent:
            edges.setdefault(child, set()).add(parent)
    return {key: record.model_copy(update={"relationships": tuple(KnowledgeRelation(source_id=key, target_id=parent,
             relation="subtechnique_of") for parent in sorted(edges.get(key, ())))}) for key, record in techniques.items()}


class AttackProvider:
    def __init__(self, path, *, revision=None):
        self._records = None
        try:
            self._records = load_bundle(path, revision)
        except (OSError, ValueError, TypeError, RecursionError):
            pass

    def lookup(self, query):
        identifier = query.identifier
        if self._records is None or not re.fullmatch(r"ATTACK-T[0-9]{4}(?:-[0-9]{3})?", identifier):
            return ReferenceMiss(identifier=identifier, status="source_unavailable")
        record = self._records.get(identifier)
        return ReferenceFound(record=record) if record else ReferenceMiss(identifier=identifier, status="not_found")
