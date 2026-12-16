import hashlib
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

from security_knowledge_core.capec import CapecProvider
from security_knowledge_core.contracts import ReferenceQuery

XML = '''<Attack_Pattern_Catalog xmlns="http://capec.mitre.org/capec-3" Name="CAPEC" Version="3.9" Date="2023-01-24">
<Attack_Patterns><Attack_Pattern ID="1" Name="Fixture A" Abstraction="Standard" Status="Stable">
<Related_Weaknesses><Related_Weakness CWE_ID="79"/><Related_Weakness CWE_ID="79"/></Related_Weaknesses>
</Attack_Pattern><Attack_Pattern ID="2" Name="Fixture B" Status="Deprecated"><Related_Weaknesses>
<Related_Weakness CWE_ID="79"/><Related_Weakness CWE_ID="89"/></Related_Weaknesses></Attack_Pattern></Attack_Patterns>
<Categories><Category ID="3" Name="Not an attack pattern"/></Categories></Attack_Pattern_Catalog>'''


class CapecTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "capec.zip"

    def write(self, xml=XML):
        with ZipFile(self.path, "w") as archive:
            archive.writestr("catalog.xml", xml)

    def test_exact_record_and_provenance(self):
        self.write()
        provider = CapecProvider(self.path)
        result = provider.lookup(ReferenceQuery(identifier="CAPEC-1"))
        self.assertEqual(result.status, "found")
        self.assertEqual(result.record.cwe_ids, ("CWE-79",))
        self.assertEqual(result.record.relationships[0].relation, "related_weakness")
        self.assertEqual(result.record.source.archive_sha256, hashlib.sha256(self.path.read_bytes()).hexdigest())
        self.assertEqual(provider.lookup(ReferenceQuery(identifier="CAPEC-3")).status, "not_found")

    def test_reverse_lookup_preserves_deprecated(self):
        self.write()
        provider = CapecProvider(self.path)
        result = provider.related_patterns("CWE-79")
        self.assertEqual([record["identifier"] for record in result["patterns"]], ["CAPEC-1", "CAPEC-2"])
        self.assertEqual(result["patterns"][1]["lifecycle_status"], "Deprecated")
        self.assertEqual(provider.related_patterns("CWE-999")["status"], "not_in_snapshot")

    def test_unavailable_and_malformed(self):
        self.assertEqual(CapecProvider(self.path).related_patterns("CWE-79")["status"], "source_unavailable")
        for xml in ("<wrong/>", XML.replace('ID="2"', 'ID="1"'), '<!DOCTYPE x [<!ENTITY a "b">]>' + XML):
            self.write(xml)
            self.assertEqual(CapecProvider(self.path).related_patterns("CWE-79")["status"], "source_unavailable")

    def test_multiple_xml_rejected(self):
        self.write()
        with ZipFile(self.path, "a") as archive:
            archive.writestr("other.xml", XML)
        self.assertEqual(CapecProvider(self.path).related_patterns("CWE-79")["status"], "source_unavailable")
