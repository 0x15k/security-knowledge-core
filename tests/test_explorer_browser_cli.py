import importlib.util
from pathlib import Path
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "benchmarks/explorer_browser.py"


@unittest.skipUnless(SCRIPT.is_file(), "source benchmark not copied with installed tests")
class ExplorerBrowserCLI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("explorer_browser", SCRIPT)
        cls.probe = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.probe)

    def test_default_smoke_remains_short(self):
        args = self.probe.parse_args([])
        self.assertEqual((args.frame_nodes, args.frame_ms), (80, 1200))
        self.assertIsNone(self.probe.expected_renderer(args))

    def test_strict_gate_demands_webgpu_and_can_sample_maximum_scene(self):
        args = self.probe.parse_args(["--require-webgpu", "--frame-nodes", "120", "--frame-ms", "30000"])
        self.assertEqual((args.frame_nodes, args.frame_ms), (120, 30000))
        self.assertEqual(self.probe.expected_renderer(args), "WebGPU")

    def test_incompatible_settings_fail_before_browser_launch(self):
        for flags in (["--software"], ["--mode", "webgl"], ["--frame-nodes", "121"], ["--frame-ms", "120001"]):
            with self.subTest(flags=flags), self.assertRaises(SystemExit):
                self.probe.parse_args(["--require-webgpu", *flags])
