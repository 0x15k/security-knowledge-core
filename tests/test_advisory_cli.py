from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from security_knowledge_core.advisory_cli import main


class AdvisoryCliTests(unittest.TestCase):
    def test_explicit_paths_and_options_reach_the_shared_sdk(self):
        with patch("security_knowledge_core.advisory_cli.LocalBgeEncoder") as model, patch(
                "security_knowledge_core.advisory_cli.AdvisorySemanticSearch.from_snapshots"
        ) as build, redirect_stdout(out := StringIO()):
            build.return_value.search.return_value = {"hits": []}
            self.assertEqual(main(["package", "--model-dir", "model", "--osv-json", "sample.json",
                                   "--source", "osv", "--limit", "3"]), 0)
        model.assert_called_once_with(Path("model"))
        build.assert_called_once_with(model.return_value, cve=None, cve_ids=[],
                                      osv_files=[Path("sample.json")], cache=None)
        build.return_value.search.assert_called_once_with("package", source_id="osv", limit=3)
        self.assertEqual(json.loads(out.getvalue()), {"hits": []})

    def test_bad_inputs_stop_before_opening_model_or_cache(self):
        for args in ([], ["--cve-id", "CVE-2026-1000"], ["--osv-json", "a", "--limit", "101"]):
            with self.subTest(args=args), patch(
                "security_knowledge_core.advisory_cli.LocalBgeEncoder"
            ) as model, redirect_stderr(StringIO()), self.assertRaises(SystemExit) as error:
                main(["sample", "--model-dir", "model", *args])
            self.assertEqual(error.exception.code, 2)
            model.assert_not_called()

    def test_missing_model_dependency_is_explicit_and_does_not_echo_query(self):
        with patch("security_knowledge_core.advisory_cli.LocalBgeEncoder", side_effect=ImportError),                 redirect_stdout(out := StringIO()), redirect_stderr(err := StringIO()):
            self.assertEqual(main(["private-marker", "--model-dir", "model", "--osv-json", "sample"]), 2)
        self.assertNotIn("private-marker", err.getvalue())
        self.assertIn("benchmark", err.getvalue())
        self.assertEqual(out.getvalue(), "")
