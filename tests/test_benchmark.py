from unittest import TestCase

from security_knowledge_core.benchmark import Judgment, evaluate


class Search:
    def search(self, query, *, source_id=None, limit=20):
        assert source_id == "cwe"
        assert limit == 2
        return {"hits": [{"record": {"identifier": identifier}}
                         for identifier in (["CWE-2", "CWE-1"] if query == "first" else ["CWE-3"])]}


class BenchmarkTests(TestCase):
    def test_metrics_and_labels(self):
        rows = [Judgment("first", "cwe", ("CWE-1", "CWE-2")), Judgment("second", "cwe", ("CWE-4",))]
        result = evaluate({"lexical": Search()}, rows, k=2, repeats=2)
        metrics = result["modes"]["lexical"]
        self.assertEqual(metrics["mrr_at_k"], 0.5)
        self.assertEqual(metrics["recall_at_k"], 0.5)
        self.assertEqual(metrics["hit_rate_at_k"], 0.5)
        self.assertEqual(len(metrics["queries"]), 2)
        self.assertEqual(metrics["samples"], 4)

    def test_empty_cases_and_invalid_bounds_rejected(self):
        with self.assertRaises(ValueError):
            evaluate({"lexical": Search()}, [], k=2)
        for invalid in (0, 101, True):
            with self.assertRaises(ValueError):
                evaluate({"lexical": Search()}, [Judgment("first", "cwe", ("CWE-1",))], k=invalid)
