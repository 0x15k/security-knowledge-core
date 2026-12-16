"""Read an operator-provisioned CAPEC XML archive without extracting files."""
import hashlib
from io import BytesIO
from pathlib import Path
import re
import xml.etree.ElementTree as ET
from zipfile import BadZipFile, ZipFile

from .attack import ATTACK_ID, reference_id
from .contracts import KnowledgeRecord, KnowledgeRelation, KnowledgeSource, ReferenceFound, ReferenceMiss, ReferenceQuery
from .sync_cwe import MAX_ARCHIVE_BYTES, MAX_XML_BYTES


def numeric_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,15}", value):
        raise ValueError("invalid CAPEC catalog identifier")
    return value


def load_catalog(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_ARCHIVE_BYTES + 1)
    if len(raw) > MAX_ARCHIVE_BYTES:
        raise ValueError("CAPEC archive exceeds size limit")
    with ZipFile(BytesIO(raw)) as archive:
        entries = [entry for entry in archive.infolist() if not entry.is_dir() and entry.filename.lower().endswith(".xml")]
        if len(entries) != 1 or entries[0].file_size > MAX_XML_BYTES:
            raise ValueError("expected one bounded CAPEC XML document")
        with archive.open(entries[0]) as stream:
            xml = stream.read(MAX_XML_BYTES + 1)
    if len(xml) > MAX_XML_BYTES:
        raise ValueError("CAPEC XML exceeds size limit")
    text = xml.decode("utf-8-sig")
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", text, re.IGNORECASE):
        raise ValueError("DTD and entity declarations are not supported")
    root = ET.fromstring(text)
    if root.tag.rsplit("}", 1)[-1] != "Attack_Pattern_Catalog":
        raise ValueError("invalid CAPEC catalog root")
    version, released = root.get("Version"), root.get("Date")
    if not version or not released:
        raise ValueError("missing CAPEC catalog provenance")
    source = KnowledgeSource(name="MITRE CAPEC", uri="https://capec.mitre.org/data/downloads.html",
                             revision=version, snapshot_at=released, archive_sha256=hashlib.sha256(raw).hexdigest())
    records, reverse = {}, {}
    for entry in root.findall("./{*}Attack_Patterns/{*}Attack_Pattern"):
        identifier = "CAPEC-" + numeric_id(entry.get("ID"))
        title = entry.get("Name")
        if identifier in records or not title or not title.strip():
            raise ValueError("invalid or duplicate CAPEC record")
        weaknesses = tuple(sorted({"CWE-" + numeric_id(node.get("CWE_ID"))
                                  for node in entry.findall("./{*}Related_Weaknesses/{*}Related_Weakness")}))
        links = tuple(KnowledgeRelation(source_id=identifier, target_id=key, relation="related_weakness")
                      for key in weaknesses)
        mapped = set()
        for mapping in entry.findall("./{*}Taxonomy_Mappings/{*}Taxonomy_Mapping"):
            if mapping.get("Taxonomy_Name") != "ATTACK":
                continue
            native = (mapping.findtext("{*}Entry_ID") or "").strip()
            if not native.startswith("T"):
                native = "T" + native
            if re.fullmatch(ATTACK_ID, native):
                mapped.add(reference_id(native))
        links += tuple(KnowledgeRelation(source_id=identifier, target_id=key, relation="taxonomy_mapping")
                       for key in sorted(mapped))
        records[identifier] = KnowledgeRecord(identifier=identifier, scope="public_reference", kind="attack_pattern",
            title=title, category=entry.get("Abstraction"), lifecycle_status=entry.get("Status"),
            uri=f"https://capec.mitre.org/data/definitions/{identifier[6:]}.html", source=source,
            cwe_ids=weaknesses, relationships=links)
        for key in weaknesses:
            reverse.setdefault(key, []).append(identifier)
    if not records:
        raise ValueError("empty CAPEC attack pattern catalog")
    return records, reverse, source


class CapecProvider:
    def __init__(self, path):
        self._records, self._reverse, self._source = None, {}, None
        try:
            self._records, self._reverse, self._source = load_catalog(path)
        except (OSError, ValueError, TypeError, RecursionError, BadZipFile, ET.ParseError, RuntimeError):
            pass

    def lookup(self, query: ReferenceQuery):
        identifier = query.identifier
        if self._records is None or not re.fullmatch(r"CAPEC-[1-9][0-9]{0,15}", identifier):
            return ReferenceMiss(identifier=identifier, status="source_unavailable")
        record = self._records.get(identifier)
        return ReferenceFound(record=record) if record else ReferenceMiss(identifier=identifier, status="not_found")

    def related_patterns(self, identifier):
        if not isinstance(identifier, str) or not re.fullmatch(r"CWE-[1-9][0-9]{0,15}", identifier):
            raise ValueError("expected CWE identifier")
        result = {"schema_version": "knowledge-capec-relations/v1", "identifier": identifier,
                  "status": "source_unavailable", "source": None}
        if self._records is not None:
            matches = sorted(self._reverse.get(identifier, []))
            result.update(status="found" if matches else "not_in_snapshot",
                          source=self._source.model_dump(mode="json"),
                          patterns=[self._records[key].model_dump(mode="json") for key in matches])
        return result
