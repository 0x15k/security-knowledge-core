from hashlib import sha256
from io import BytesIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import URLError
from zipfile import ZipFile

from security_knowledge_core.cwe import load_snapshot
from security_knowledge_core.refresh_cwe import refresh_release, release_url, download_release
from security_knowledge_core.sync_cwe import build_snapshot, rollback_snapshot


def release(version, title="Fixture weakness"):
    xml = (f'<Weakness_Catalog Name="CWE" Version="{version}" Date="2026-01-01">'
           f'<Weaknesses><Weakness ID="79" Name="{title}" /></Weaknesses></Weakness_Catalog>')
    stream = BytesIO()
    with ZipFile(stream, "w") as archive:
        archive.writestr("cwe.xml", xml)
    return stream.getvalue()


class RefreshTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "cwe.json"

    def test_exact_version_digest_and_idempotence(self):
        raw = release("5.0")
        kwargs = {"fetch": lambda _: raw, "expected_sha256": sha256(raw).hexdigest()}
        self.assertEqual(refresh_release("5.0", self.path, **kwargs)["status"], "updated")
        self.assertEqual(refresh_release("5.0", self.path, **kwargs)["status"], "unchanged")
        snapshot = load_snapshot(self.path)
        self.assertEqual(snapshot["schema"], "cwe-name-snapshot/v2")
        self.assertEqual(snapshot["common_names"], {})
        self.assertEqual(snapshot["source"]["uri"], release_url("5.0"))

    def test_common_name_overlay_from_alternate_terms(self):
        xml = ('<Weakness_Catalog Name="CWE" Version="5.0" Date="2026-01-01">'
               '<Weaknesses>'
               '<Weakness ID="78" Name="Improper Neutralization of Special Elements">'
               '<Alternate_Terms>'
               '<Alternate_Term><Term>Ignored alias</Term><Role>Other</Role></Alternate_Term>'
               '<Alternate_Term><Term> OS Command Injection </Term><Role>Common-Name</Role></Alternate_Term>'
               '<Alternate_Term><Term>Later alias</Term><Role>Common-Name</Role></Alternate_Term>'
               '</Alternate_Terms></Weakness>'
               '<Weakness ID="79" Name="Fixture without alias" />'
               '</Weaknesses></Weakness_Catalog>')
        archive_path = self.path.with_suffix(".zip")
        with ZipFile(archive_path, "w") as archive:
            archive.writestr("cwe.xml", xml)
        snapshot = build_snapshot(archive_path, source_uri=release_url("5.0"))
        self.assertEqual(snapshot["schema"], "cwe-name-snapshot/v2")
        self.assertEqual(snapshot["common_names"], {"78": "OS Command Injection"})
        self.assertEqual(snapshot["names"]["79"], "Fixture without alias")
        self.assertNotIn("79", snapshot["common_names"])

    def test_failures_keep_snapshot(self):
        refresh_release("5.0", self.path, fetch=release)
        before = self.path.read_bytes()
        for args in ({"fetch": lambda _: release("4.9")},
                     {"fetch": release, "expected_sha256": "0" * 64},
                     {"fetch": lambda _: release("5.0", "Changed")}):
            with self.assertRaises(ValueError):
                refresh_release("5.0", self.path, **args)
            self.assertEqual(self.path.read_bytes(), before)
        with self.assertRaises(URLError):
            refresh_release("5.1", self.path, fetch=lambda _: (_ for _ in ()).throw(URLError("offline")))
        self.assertEqual(self.path.read_bytes(), before)

    def test_downgrade_blocked_even_after_rollback(self):
        refresh_release("5.0", self.path, fetch=release)
        refresh_release("5.1", self.path, fetch=release)
        rollback_snapshot(self.path)
        before = self.path.read_bytes()
        with self.assertRaises(ValueError):
            refresh_release("5.0", self.path, fetch=release)
        self.assertEqual(self.path.read_bytes(), before)

    def test_fixed_source(self):
        self.assertEqual(release_url("5.0"), "https://cwe.mitre.org/data/xml/cwec_v5.0.xml.zip")
        with self.assertRaises(ValueError):
            release_url("https://example.invalid")
        with patch("security_knowledge_core.refresh_cwe.build_opener") as opener:
            response = opener.return_value.open.return_value.__enter__.return_value
            response.status = 200
            response.geturl.return_value = "https://example.invalid/redirect.zip"
            with self.assertRaises(ValueError):
                download_release("5.0")
