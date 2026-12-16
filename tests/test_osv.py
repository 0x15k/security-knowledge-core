import hashlib
import json
import unittest
from unittest.mock import patch

from security_knowledge_core.osv import AdvisoryUnavailable, query_package, URL


def raw(value):
    return json.dumps(value).encode()


class OSVTests(unittest.TestCase):
    def test_empty_complete(self):
        result = query_package("example", "1", "PyPI", fetch=lambda _: b"{}")
        self.assertEqual(result["advisories"], [])
        self.assertEqual(result["source"]["page_sha256"], [hashlib.sha256(b"{}").hexdigest()])

    def test_pages_and_original_records(self):
        advisory = {"id": "OSV-A", "aliases": ["CVE-2020-0001"], "affected": [{"ranges": []}]}
        calls = []

        def fetch(payload):
            calls.append(payload)
            return raw({"vulns": [advisory], "next_page_token": "next"} if len(calls) == 1
                       else {"vulns": [advisory, {"id": "OSV-B"}]})

        result = query_package("example", "1", "PyPI", fetch=fetch)
        self.assertEqual(result["advisories"], [advisory, {"id": "OSV-B"}])
        self.assertEqual(calls[0], {"package": {"name": "example", "ecosystem": "PyPI"}, "version": "1"})
        self.assertEqual(calls[1]["page_token"], "next")
        self.assertEqual(result["source"]["uri"], URL)

    def test_malformed_and_incomplete_fail_closed(self):
        for page in ([], {"error": "unavailable"}, {"vulns": None}, {"vulns": [{}]},
                     {"unknown": 1}, {"next_page_token": 12}, {"next_page_token": "repeat"}):
            with self.subTest(page=page), self.assertRaises(AdvisoryUnavailable):
                query_package("example", "1", "PyPI", fetch=lambda _: raw(page))

    def test_second_page_failure(self):
        pages = iter([raw({"vulns": [{"id": "OSV-A"}], "next_page_token": "next"}), b"invalid"])
        with self.assertRaises(AdvisoryUnavailable):
            query_package("example", "1", "PyPI", fetch=lambda _: next(pages))

    def test_conflicting_records(self):
        page = raw({"vulns": [{"id": "OSV-A", "summary": "one"}, {"id": "OSV-A", "summary": "two"}]})
        with self.assertRaises(AdvisoryUnavailable):
            query_package("example", "1", "PyPI", fetch=lambda _: page)

    def test_limits_and_invalid_input(self):
        with self.assertRaises(ValueError):
            query_package("", "1", "PyPI", fetch=lambda _: self.fail("unexpected network"))
        with patch("security_knowledge_core.osv.MAX_PAGE_BYTES", 1):
            with self.assertRaises(AdvisoryUnavailable):
                query_package("example", "1", "PyPI", fetch=lambda _: b"{}")
        with patch("security_knowledge_core.osv.MAX_PAGES", 1):
            with self.assertRaises(AdvisoryUnavailable):
                query_package("example", "1", "PyPI", fetch=lambda _: raw({"next_page_token": "next"}))
