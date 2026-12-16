import contextlib
import io
import json
import unittest
from unittest.mock import Mock, patch

from security_knowledge_core.cli import main
from security_knowledge_core.contracts import KnowledgeRecord, KnowledgeSource, ReferenceFound, ReferenceMiss, ReferenceQuery
from security_knowledge_core.registry import ReferenceRegistry


def query(identifier):
    return ReferenceQuery(identifier=identifier)


class RegistryTests(unittest.TestCase):
    def test_namespace_dispatch_and_no_fallback(self):
        cwe, owasp = Mock(), Mock()
        cwe.lookup.return_value = ReferenceMiss(identifier="CWE-79", status="source_unavailable")
        owasp.lookup.return_value = ReferenceMiss(identifier="MASWE-0001", status="not_found")
        registry = ReferenceRegistry({"cwe": cwe, "owasp": owasp})
        self.assertEqual(registry.lookup(query("CWE-79")).status, "source_unavailable")
        owasp.lookup.assert_not_called()
        self.assertEqual(registry.lookup(query("MASWE-0001")).status, "not_found")
        cwe.lookup.assert_called_once_with(query("CWE-79"))

    def test_unsupported_and_unconfigured_namespaces(self):
        registry = ReferenceRegistry({})
        for identifier in ("CVE-2025-1234", "VULN-0001", "CAPEC-1", "ATTACK-T1059"):
            self.assertEqual(registry.lookup(query(identifier)).status, "source_unavailable")
        with self.assertRaises(ValueError):
            ReferenceRegistry({"unknown": Mock()})

    def test_wrong_identity_and_private_scope_rejected(self):
        provider = Mock()
        registry = ReferenceRegistry({"cwe": provider})
        for identifier, scope in (("CWE-89", "public_reference"), ("CWE-79", "mobile_domain")):
            provider.lookup.return_value = ReferenceFound(record=KnowledgeRecord(identifier=identifier,
                kind="weakness", scope=scope, source=KnowledgeSource(name="fixture")))
            self.assertEqual(registry.lookup(query("CWE-79")).status, "source_unavailable")
        provider.lookup.return_value = ReferenceMiss(identifier="CWE-89", status="not_found")
        self.assertEqual(registry.lookup(query("CWE-79")).status, "source_unavailable")

    def test_provider_failure_and_registry_copy(self):
        provider = Mock()
        provider.lookup.side_effect = OSError("offline")
        mapping = {"cwe": provider}
        registry = ReferenceRegistry(mapping)
        mapping.clear()
        self.assertEqual(registry.lookup(query("CWE-79")).status, "source_unavailable")
        provider.lookup.assert_called_once()

    def test_cli_preserves_wire_contract_and_snapshot_option(self):
        provider = Mock()
        provider.lookup.return_value = ReferenceMiss(identifier="CWE-79", status="not_found")
        with patch("security_knowledge_core.cli.build_registry", return_value=provider) as build:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["CWE-79", "--snapshot", "cwe.json"]), 0)
            self.assertEqual(str(build.call_args.args[0].cwe_snapshot), "cwe.json")
            self.assertEqual(json.loads(output.getvalue())["schema_version"], "knowledge-reference/v1")

    def test_cli_schema_does_not_load_providers(self):
        with patch("security_knowledge_core.cli.build_registry") as build:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["--schema"]), 0)
            build.assert_not_called()
