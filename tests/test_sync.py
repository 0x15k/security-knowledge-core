import asyncio
from contextlib import closing
import contextlib
import fcntl
from http.client import HTTPConnection
import importlib.util
import io
import json
import os
from pathlib import Path
import plistlib
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from security_knowledge_core import sync
from security_knowledge_core.generation_reader import GenerationReader
from security_knowledge_core.cli import main as cli_main
from security_knowledge_core.kev import refresh_kev
from security_knowledge_core.refresh_taxonomy import refresh_attack, refresh_capec
from security_knowledge_core.sync_cwe import _publication_lock, _publish_locked
from security_knowledge_core.transport import build_read_service, make_http_server, make_mcp_server
from sync_fixtures import attack_bundle, attack_fetch, capec_zip, cwe_snapshot, kev_catalog


class Upstream:
    """Mutable fake of the official sources, wired through the real refreshers."""

    def __init__(self):
        self.capec = capec_zip("3.9")
        self.attack = attack_bundle("20.1", techniques=10)
        self.attack_versions = ("20.1",)
        self.kev = kev_catalog(1)
        self.cwe = cwe_snapshot("5.1")
        self.down = set()

    def providers(self):
        def guarded(name, function):
            def provider(root):
                if name in self.down:
                    raise OSError(name + " unavailable")
                return function(root)
            return provider

        def cwe(root):
            output = root / "cwe.json"
            with _publication_lock(output):
                changed = _publish_locked(self.cwe, output)
            return {"schema_version": "knowledge-refresh/v1", "status": "updated" if changed else "unchanged"}

        return {"capec": guarded("capec", lambda root: refresh_capec(root / "capec.zip", fetch=lambda: self.capec)),
                "attack": guarded("attack", lambda root: refresh_attack(
                    root / "attack-enterprise.json", fetch=attack_fetch(self.attack, self.attack_versions))),
                "kev": guarded("kev", lambda root: refresh_kev(root / "kev.json", fetch=lambda: self.kev)),
                "cwe": guarded("cwe", cwe)}


class SyncTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name) / "knowledge"
        self.upstream = Upstream()

    def run_sync(self, **kwargs):
        return sync.run(self.root, providers=self.upstream.providers(), **kwargs)

    def statuses(self, report):
        return {item["source_id"]: item["status"] for item in report["sources"]}

    def current(self):
        return sync.Layout(self.root).generation(self.root / "current")

    def test_first_run_publishes_verified_generation_readable_by_services(self):
        report = self.run_sync()
        self.assertEqual(report["status"], "ok")
        self.assertEqual(self.statuses(report), dict.fromkeys(("attack", "capec", "cwe", "kev", "owasp"), "updated"))
        self.assertEqual([item["source_id"] for item in report["unsupported"]], ["cve", "epss", "nvd", "osv"])
        manifest = sync.verify_generation(self.root / "current")
        self.assertEqual({key: value["records"] for key, value in manifest["sources"].items()},
                         {"attack": 10, "capec": 3, "cwe": 985, "kev": 2, "owasp": 630})
        self.assertEqual(manifest["corpus"]["records"], 10 + 3 + 985 + 630)
        self.assertEqual(manifest["sources"]["capec"]["origin"], "synced")
        self.assertEqual(manifest["sources"]["owasp"]["origin"], "bundled")
        database = self.root / "current" / "knowledge.db"
        self.assertEqual(oct(database.stat().st_mode & 0o777), "0o444")
        service = build_read_service(database)
        for identifier in ("CAPEC-1", "ATTACK-T1001", "CWE-79", "MASVS-STORAGE-1"):
            self.assertEqual(service.lookup(identifier)["status"], "found", identifier)
        hits = service.search("Fixture pattern", mode="lexical", source_id="capec", limit=10)
        self.assertEqual(len(hits["hits"]), 3)
        state = json.loads((self.root / "state" / "last-run.json").read_bytes())
        self.assertEqual(state["generation"]["current"], self.current().name)

    def test_unchanged_upstream_reuses_generation(self):
        first = self.run_sync()
        second = self.run_sync()
        self.assertEqual(second["status"], "ok")
        self.assertFalse(second["generation"]["activated"])
        self.assertEqual(second["generation"]["current"], first["generation"]["current"])
        self.assertEqual(set(self.statuses(second).values()), {"unchanged"})
        self.assertEqual(len([p for p in (self.root / "generations").iterdir()]), 1)

    def test_failed_source_keeps_its_last_valid_data(self):
        self.run_sync()
        self.upstream.down.add("capec")
        self.upstream.attack = attack_bundle("20.2", techniques=11)
        self.upstream.attack_versions = ("20.1", "20.2")
        report = self.run_sync()
        self.assertEqual(report["status"], "partial")
        self.assertEqual(self.statuses(report)["capec"], "failed")
        self.assertEqual(self.statuses(report)["attack"], "updated")
        self.assertTrue(report["generation"]["activated"])
        manifest = sync.verify_generation(self.root / "current")
        self.assertEqual(manifest["sources"]["capec"]["records"], 3)
        self.assertEqual(manifest["sources"]["attack"]["revision"], "enterprise-20.2")

    def test_all_downloads_failing_still_serves_bundled_then_previous_data(self):
        self.upstream.down.update(("capec", "attack", "kev", "cwe"))
        report = self.run_sync()
        self.assertEqual(report["status"], "partial")
        self.assertEqual(self.statuses(report),
                         {"attack": "failed", "capec": "failed", "cwe": "failed", "kev": "failed", "owasp": "updated"})
        manifest = sync.verify_generation(self.root / "current")
        self.assertEqual(sorted(manifest["sources"]), ["cwe", "owasp"])
        self.assertEqual(manifest["sources"]["cwe"]["origin"], "bundled")

    def test_corrupt_snapshot_falls_back_to_last_verified_input(self):
        self.run_sync()
        snapshot = self.root / "sources" / "capec.zip"
        snapshot.write_bytes(b"corrupt")
        report = self.run_sync(offline=True)
        capec = next(item for item in report["sources"] if item["source_id"] == "capec")
        self.assertEqual(capec["status"], "failed")
        self.assertEqual(capec["origin"], "last_verified")
        self.assertEqual(capec["rejected"][0]["reason"], "invalid")
        self.assertEqual(sync.verify_generation(self.root / "current")["sources"]["capec"]["records"], 3)

    def test_shrink_guard_and_explicit_override(self):
        self.run_sync()
        self.upstream.attack = attack_bundle("20.2", techniques=2)
        self.upstream.attack_versions = ("20.2",)
        report = self.run_sync()
        attack = next(item for item in report["sources"] if item["source_id"] == "attack")
        self.assertEqual((attack["status"], attack["rejected"][0]["reason"]), ("failed", "shrink_guard"))
        self.assertEqual(sync.verify_generation(self.root / "current")["sources"]["attack"]["records"], 10)
        report = self.run_sync(offline=True, allow_shrink=True)
        self.assertEqual(self.statuses(report)["attack"], "updated")
        self.assertEqual(sync.verify_generation(self.root / "current")["sources"]["attack"]["records"], 2)

    def test_older_snapshot_never_replaces_active_data(self):
        self.run_sync()
        older = cwe_snapshot("4.9")
        (self.root / "sources" / "cwe.json").chmod(0o644)
        (self.root / "sources" / "cwe.json").write_bytes(older)
        report = self.run_sync(offline=True)
        cwe = next(item for item in report["sources"] if item["source_id"] == "cwe")
        self.assertEqual(cwe["rejected"][0]["reason"], "older_than_active")
        self.assertEqual(sync.verify_generation(self.root / "current")["sources"]["cwe"]["revision"], "5.1")

    def test_build_failure_leaves_current_untouched(self):
        self.run_sync()
        before = self.current()
        self.upstream.cwe = cwe_snapshot("5.2", extra=2)
        with patch("security_knowledge_core.sync.ingest", side_effect=sqlite3.OperationalError("disk full")):
            report = self.run_sync()
        self.assertEqual(report["status"], "failed")
        self.assertFalse(report["generation"]["activated"])
        self.assertEqual(self.current(), before)
        self.assertEqual([p.name for p in (self.root / "generations").iterdir()], [before.name])

    def test_failed_post_activation_check_restores_previous_generation(self):
        self.run_sync()
        before = self.current()
        self.upstream.cwe = cwe_snapshot("5.2", extra=2)
        original = sync.verify_generation

        def verify(path):
            if Path(path) == self.root / "current" and self.current() != before:
                raise sync.GenerationInvalid("simulated")
            return original(path)

        with patch("security_knowledge_core.sync.verify_generation", side_effect=verify):
            report = self.run_sync()
        self.assertEqual(report["status"], "failed")
        self.assertEqual(self.current(), before)

    def test_rollback_holds_rejected_content_until_upstream_changes(self):
        first = self.run_sync()["generation"]["current"]
        self.upstream.cwe = cwe_snapshot("5.2", extra=2)
        second = self.run_sync()["generation"]["current"]
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(cli_main(["sync", "rollback", "--root", str(self.root)]), 0)
        self.assertEqual(json.loads(output.getvalue())["current"], first)
        self.assertEqual(self.current().name, first)
        held = self.run_sync()
        self.assertEqual(held["status"], "held")
        self.assertEqual(self.current().name, first)
        self.upstream.cwe = cwe_snapshot("5.3", extra=3)
        report = self.run_sync()
        self.assertEqual(report["status"], "ok")
        self.assertNotIn(self.current().name, (first, second))
        self.assertFalse((self.root / "state" / "rollback-hold.json").exists())

    def test_tampered_active_generation_is_detected_and_rebuilt(self):
        self.run_sync()
        database = self.root / "current" / "knowledge.db"
        database.chmod(0o644)
        with sqlite3.connect(database) as db:
            db.execute("DELETE FROM records WHERE identifier='CAPEC-1'")
        status = sync.status(self.root, verify=True)
        self.assertIn("error", status)
        report = self.run_sync()
        self.assertTrue(report["generation"]["activated"])
        self.assertIn("digest", report["active_error"])
        sync.verify_generation(self.root / "current")

    def test_concurrent_run_reports_busy(self):
        self.root.mkdir(parents=True)
        with (self.root / "sync.lock").open("a+b") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            report = self.run_sync()
        self.assertEqual(report["status"], "busy")
        self.assertFalse((self.root / "current").exists())

    def test_prune_keeps_current_previous_and_recent(self):
        for revision in ("5.1", "5.2", "5.3", "5.4", "5.5"):
            self.upstream.cwe = cwe_snapshot(revision, extra=int(revision[-1]))
            self.run_sync(keep=2)
        names = sorted(p.name for p in (self.root / "generations").iterdir())
        self.assertEqual(len(names), 2)
        self.assertIn(self.current().name, names)
        self.assertIn(sync.Layout(self.root).generation(self.root / "previous").name, names)
        with self.assertRaises(ValueError):
            self.run_sync(keep=1)

    def test_status_health_detects_failed_and_old_runs(self):
        self.run_sync()
        healthy = sync.status(self.root, verify=True, require_ok=True, max_age_hours=24)
        self.assertEqual(healthy["health"], "ok")
        last = self.root / "state" / "last-run.json"
        report = json.loads(last.read_text())
        report["status"] = "partial"
        last.write_text(json.dumps(report))
        self.assertEqual(sync.status(self.root, require_ok=True)["health"], "degraded")
        report["finished_at"] = "2020-01-01T00:00:00Z"
        last.write_text(json.dumps(report))
        self.assertEqual(sync.status(self.root, max_age_hours=24)["health"], "stale")
        with self.assertRaises(ValueError):
            sync.status(self.root, max_age_hours=0)


class GenerationAdoptionTests(unittest.TestCase):
    @unittest.skipUnless(importlib.util.find_spec("mcp"), "optional MCP dependency not installed")
    def test_running_mcp_adopts_next_generation(self):
        from mcp.shared.memory import create_connected_server_and_client_session

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "knowledge"
            upstream = Upstream()
            sync.run(root, providers=upstream.providers())
            reader = GenerationReader(root)

            async def check():
                server = make_mcp_server(reader)
                async with create_connected_server_and_client_session(server._mcp_server) as client:
                    first = await client.call_tool("lookup_reference", {"identifier": "CWE-79"})
                    self.assertEqual(first.structuredContent["status"], "found")
                    before = reader.health()["generation"]
                    upstream.cwe = cwe_snapshot("5.2", extra=2)
                    self.assertEqual(sync.run(root, providers=upstream.providers())["status"], "ok")
                    second = await client.call_tool("lookup_reference", {"identifier": "CWE-79"})
                    self.assertEqual(second.structuredContent["status"], "found")
                    self.assertNotEqual(reader.health()["generation"], before)

            asyncio.run(check())

    def test_running_rest_and_explorer_adopt_verified_generation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "knowledge"
            upstream = Upstream()
            self.assertEqual(sync.run(root, providers=upstream.providers())["status"], "ok")
            reader = GenerationReader(root)
            first = reader.health()["generation"]
            service, _ = reader.snapshot()
            with make_http_server(service, port=0, generation_reader=reader) as server:
                worker = threading.Thread(target=server.serve_forever, daemon=True)
                worker.start()
                try:
                    def get(path):
                        with closing(HTTPConnection("127.0.0.1", server.server_port, timeout=5)) as client:
                            client.request("GET", path)
                            reply = client.getresponse()
                            return reply.status, json.loads(reply.read())

                    self.assertEqual(get("/v1/references/CWE-79")[1]["status"], "found")
                    upstream.cwe = cwe_snapshot("5.2", extra=2)
                    self.assertEqual(sync.run(root, providers=upstream.providers())["status"], "ok")
                    code, health = get("/v1/knowledge/status")
                    self.assertEqual(code, 200)
                    self.assertNotEqual(health["generation"], first)
                    self.assertIsNone(health["adoption_error"])
                    self.assertEqual(health["last_run_status"], "ok")
                    self.assertEqual(get("/v1/explorer/graph?center=CWE-79")[0], 200)
                    self.assertEqual(get("/v1/search?q=CWE-79")[0], 200)
                    with patch("security_knowledge_core.generation_reader.verify_generation",
                               side_effect=sync.GenerationInvalid("bad generation")):
                        upstream.cwe = cwe_snapshot("5.3", extra=3)
                        self.assertEqual(sync.run(root, providers=upstream.providers())["status"], "ok")
                        _, health = get("/v1/knowledge/status")
                        self.assertEqual(health["adoption_error"], "GenerationInvalid")
                        self.assertEqual(get("/v1/references/CWE-79")[0], 200)
                finally:
                    server.shutdown()
                    worker.join(timeout=5)


class ServedGenerationTests(unittest.TestCase):
    """REST and MCP read the active generation exactly like any other graph database."""

    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.root = Path(cls.directory.name)
        report = sync.run(cls.root, providers=Upstream().providers())
        assert report["status"] == "ok", report
        cls.service = build_read_service(cls.root / "current" / "knowledge.db")

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def test_rest_routes(self):
        with make_http_server(self.service, port=0) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                with closing(HTTPConnection("127.0.0.1", server.server_port, timeout=5)) as client:
                    client.request("GET", "/v1/references/CAPEC-2")
                    reply = client.getresponse()
                    self.assertEqual(reply.status, 200)
                    self.assertEqual(json.loads(reply.read())["status"], "found")
                    client.request("GET", "/v1/search?q=Fixture+technique&source=attack&limit=20")
                    reply = client.getresponse()
                    self.assertEqual(reply.status, 200)
                    self.assertEqual(len(json.loads(reply.read())["hits"]), 10)
            finally:
                server.shutdown()
                worker.join(timeout=5)

    @unittest.skipUnless(importlib.util.find_spec("mcp"), "optional MCP dependency not installed")
    def test_mcp_tools(self):
        from mcp.shared.memory import create_connected_server_and_client_session

        async def check():
            server = make_mcp_server(self.service)
            async with create_connected_server_and_client_session(server._mcp_server) as client:
                lookup = await client.call_tool("lookup_reference", {"identifier": "ATTACK-T1001"})
                self.assertFalse(lookup.isError)
                self.assertEqual(lookup.structuredContent["status"], "found")
        asyncio.run(check())


class ScheduleAndCliTests(unittest.TestCase):
    def test_offline_cli_run_from_installed_package(self):
        with tempfile.TemporaryDirectory() as directory:
            command = [sys.executable, "-m", "security_knowledge_core.cli", "sync", "run", "--offline",
                       "--root", directory]
            completed = subprocess.run(command, capture_output=True, text=True, timeout=300, cwd=directory)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            report = json.loads(completed.stdout)
            self.assertEqual(report["schema_version"], "knowledge-sync-run/v1")
            self.assertEqual({item["source_id"]: item["status"] for item in report["sources"]},
                             {"attack": "unavailable", "capec": "unavailable", "cwe": "updated",
                              "kev": "unavailable", "owasp": "updated"})
            status = subprocess.run([sys.executable, "-m", "security_knowledge_core.sync", "status", "--verify",
                                     "--root", directory], capture_output=True, text=True, timeout=300, cwd=directory)
            self.assertEqual(status.returncode, 0, status.stderr)
            self.assertTrue(json.loads(status.stdout)["verified"])

    def test_launchd_plist_runs_one_finite_sync(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(cli_main(["sync", "schedule", "launchd", "--root", "/tmp/k & <root>"]), 0)
        plist = plistlib.loads(output.getvalue().encode())
        self.assertEqual(plist["ProgramArguments"][1:], ["-m", "security_knowledge_core.sync", "run", "--root",
                                                         "/tmp/k & <root>"])
        self.assertEqual(plist["StartInterval"], 86400)
        self.assertFalse(plist["RunAtLoad"])
        self.assertNotIn("KeepAlive", plist)
        with self.assertRaises(ValueError):
            sync.launchd_plist("/tmp/k", interval=60)

    def test_checked_in_templates_match_generator(self):
        deploy = Path(__file__).resolve().parent.parent / "deploy"
        if not deploy.is_dir():
            self.skipTest("deploy templates live in the source checkout only")
        with patch.object(sys, "executable", "__PYTHON__"):
            plist = sync.launchd_plist("/__ROOT__")
            cron = sync.cron_line("/__ROOT__")
        self.assertEqual((deploy / "launchd" / "local.security-knowledge.sync.plist").read_text(), plist)
        self.assertTrue((deploy / "cron" / "security-knowledge-sync.cron").read_text().endswith(cron))

    def test_cron_line_is_quoted(self):
        line = sync.cron_line("/tmp/k root", schedule="5 3 * * 1")
        self.assertTrue(line.startswith("5 3 * * 1 "))
        self.assertIn("'/tmp/k root'", line)
        for bad in ("@daily", "5 3 * *", "5 3 * * 1; rm"):
            with self.assertRaises(ValueError):
                sync.cron_line("/tmp/k", schedule=bad)

    def test_reference_lookup_cli_is_unchanged(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(cli_main(["CWE-79"]), 0)
        self.assertEqual(json.loads(output.getvalue())["status"], "found")

    def test_status_without_generation(self):
        with tempfile.TemporaryDirectory() as directory:
            result = sync.status(Path(directory))
        self.assertIsNone(result["current"])
        self.assertIsNone(result["last_run"])


if __name__ == "__main__":
    unittest.main()
