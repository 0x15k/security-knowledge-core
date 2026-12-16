import hashlib
import json
import unittest
from urllib.error import URLError
from unittest.mock import patch

from security_knowledge_core.nvd import lookup, parse_response, query_url, download

ID = "CVE-2024-3094"


def response(record=None):
    records = [] if record is None else [{"cve": record}]
    return {"format": "NVD_CVE", "version": "2.0", "timestamp": "2026-01-01T12:00:00.000",
            "resultsPerPage": len(records), "startIndex": 0, "totalResults": len(records),
            "vulnerabilities": records}


def raw(data):
    return json.dumps(data).encode()


class NvdTests(unittest.TestCase):
    def test_native_metrics_and_digest(self):
        record = {"id": ID, "metrics": {"cvssMetricV31": [{"source": "fixture", "cvssData": {"baseScore": 7.5}}]},
                  "configurations": [], "references": []}
        payload = raw(response(record))
        result = lookup(ID, fetch=lambda _: payload)
        self.assertEqual(result["status"], "found")
        self.assertEqual(result["record"], record)
        self.assertEqual(result["source"]["sha256"], hashlib.sha256(payload).hexdigest())

    def test_empty_not_found_and_unavailable(self):
        self.assertEqual(lookup(ID, fetch=lambda _: raw(response()))["status"], "not_found")
        def unavailable(_):
            raise URLError("offline")
        self.assertEqual(lookup(ID, fetch=unavailable)["status"], "source_unavailable")

    def test_invalid_identity_and_pagination(self):
        for data in (response({"id": "CVE-2024-9999"}), dict(response(), totalResults=1),
                     dict(response(), startIndex=1), dict(response(), format="wrong"),
                     dict(response(), totalResults=False)):
            self.assertEqual(lookup(ID, fetch=lambda _: raw(data))["status"], "source_unavailable")

    def test_invalid_identifier_and_size(self):
        with self.assertRaises(ValueError):
            lookup("../private", fetch=lambda _: self.fail("unexpected network"))
        with patch("security_knowledge_core.nvd.MAX_BYTES", 1):
            with self.assertRaises(ValueError):
                parse_response(b"{}", ID)

    def test_fixed_url_and_redirect_rejection(self):
        self.assertTrue(query_url(ID).endswith("?cveIds=" + ID))
        with patch("security_knowledge_core.nvd.build_opener") as opener:
            response_mock = opener.return_value.open.return_value.__enter__.return_value
            response_mock.status = 200
            response_mock.geturl.return_value = "https://example.invalid"
            with self.assertRaises(ValueError):
                download(ID)
