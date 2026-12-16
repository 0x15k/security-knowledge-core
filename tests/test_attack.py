import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

from security_knowledge_core.attack import AttackProvider, reference_id
from security_knowledge_core.capec import CapecProvider
from security_knowledge_core.contracts import ReferenceQuery


def technique(native, stix, **extra):
    return {"type": "attack-pattern", "spec_version": "2.1", "id": "attack-pattern--" + stix,
            "name": "Fixture " + native, "external_references": [{"source_name": "mitre-attack", "external_id": native}], **extra}


class AttackTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "attack.json"

    def write(self, objects):
        self.path.write_text(json.dumps({"type": "bundle", "objects": objects}))

    def test_native_ids_lifecycle_and_explicit_relationship(self):
        self.write([technique("T1059", "a"), technique("T1059.001", "b", revoked=True),
                    {"type": "relationship", "relationship_type": "subtechnique-of", "source_ref": "attack-pattern--b", "target_ref": "attack-pattern--a"}])
        result = AttackProvider(self.path, revision="fixture").lookup(ReferenceQuery(identifier=reference_id("T1059.001")))
        self.assertEqual(result.status, "found")
        self.assertEqual(result.record.lifecycle_status, "revoked")
        self.assertEqual(result.record.relationships[0].target_id, "ATTACK-T1059")
        self.assertEqual(result.record.source.archive_sha256, hashlib.sha256(self.path.read_bytes()).hexdigest())

    def test_no_inferred_edges(self):
        self.write([technique("T1059", "a"), technique("T1059.001", "b")])
        provider = AttackProvider(self.path)
        self.assertEqual(provider.lookup(ReferenceQuery(identifier="ATTACK-T1059-001")).record.relationships, ())
        self.assertEqual(provider.lookup(ReferenceQuery(identifier="ATTACK-T9999")).status, "not_found")

    def test_duplicate_invalid_and_unavailable(self):
        query = ReferenceQuery(identifier="ATTACK-T1059")
        self.assertEqual(AttackProvider(self.path).lookup(query).status, "source_unavailable")
        self.write([technique("T1059", "a"), technique("T1059", "b")])
        self.assertEqual(AttackProvider(self.path).lookup(query).status, "source_unavailable")
        with self.assertRaises(ValueError):
            reference_id("../private")

    def test_capec_mapping_is_not_equivalence(self):
        archive = self.path.with_suffix(".zip")
        xml = '''<Attack_Pattern_Catalog Name="CAPEC" Version="3.9" Date="2023-01-24"><Attack_Patterns>
        <Attack_Pattern ID="1" Name="Fixture"><Taxonomy_Mappings><Taxonomy_Mapping Taxonomy_Name="ATTACK">
        <Entry_ID>1059.001</Entry_ID></Taxonomy_Mapping><Taxonomy_Mapping Taxonomy_Name="Other"><Entry_ID>9999</Entry_ID>
        </Taxonomy_Mapping></Taxonomy_Mappings></Attack_Pattern></Attack_Patterns></Attack_Pattern_Catalog>'''
        with ZipFile(archive, "w") as bundle:
            bundle.writestr("capec.xml", xml)
        result = CapecProvider(archive).lookup(ReferenceQuery(identifier="CAPEC-1"))
        self.assertEqual([(link.target_id, link.relation) for link in result.record.relationships], [("ATTACK-T1059-001", "taxonomy_mapping")])
