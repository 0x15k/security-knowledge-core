import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from security_knowledge_core.refresh import main, run_refresh


def result(status="unchanged"):
    return {"schema_version": "knowledge-refresh/v1", "status": status}


class RefreshRunnerTests(unittest.TestCase):
    def test_deduplicates_and_orders_sources(self):
        calls = []
        root = Path("snapshots")

        def provider(name):
            def refresh(path):
                self.assertEqual(path, root)
                calls.append(name)
                return result()
            return refresh

        report = run_refresh(root, ["b", "a", "b"], providers={"a": provider("a"), "b": provider("b")})
        self.assertEqual(calls, ["a", "b"])
        self.assertEqual(report["status"], "ok")

    def test_failure_does_not_stop_other_sources(self):
        def unavailable(_):
            raise OSError("network unavailable")

        report = run_refresh(Path("snapshots"), providers={"a": unavailable, "b": lambda _: result("updated")})
        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["results"][0]["error_type"], "OSError")
        self.assertEqual(report["results"][1]["status"], "updated")

    def test_invalid_provider_response_is_failure(self):
        report = run_refresh(Path("snapshots"), providers={"a": lambda _: {"status": "updated"}})
        self.assertEqual(report["status"], "failed")

    def test_invalid_selection_never_invokes_provider(self):
        for selection in ([], ["a", "unknown"]):
            with self.assertRaises(ValueError):
                run_refresh(Path("snapshots"), selection, providers={"a": lambda _: self.fail("unexpected call")})

    def test_cli_exit_and_machine_readable_output(self):
        with tempfile.TemporaryDirectory() as directory:
            for status, expected in (("updated", 0), ("invalid", 2)):
                with patch("security_knowledge_core.refresh.refresh_latest", return_value=result(status)) as refresh:
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output):
                        self.assertEqual(main(["--root", directory, "--source", "cwe"]), expected)
                    refresh.assert_called_once_with(Path(directory) / "cwe.json")
                    self.assertEqual(json.loads(output.getvalue())["schema_version"], "knowledge-refresh-run/v1")
