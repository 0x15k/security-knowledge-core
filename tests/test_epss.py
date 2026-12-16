import hashlib
import json
import unittest
from urllib.error import URLError
from unittest.mock import patch

from security_knowledge_core.epss import lookup, parse_response, query_url, download

ID = "CVE-2024-3094"
DATE = "2026-01-01"


def response(record=None):
    rows = [] if record is None else [record]
    return {"status": "OK", "status-code": 200, "version": "1.0", "total": len(rows),
            "offset": 0, "limit": 100, "data": rows}


def raw(data):
    return json.dumps(data).encode()


def score(**overrides):
    return {"cve": ID, "epss": "0.123456789", "percentile": "0.987654321", "date": DATE, **overrides}


class EpssTests(unittest.TestCase):
    def test_native_score_date_and_digest(self):
        payload = raw(response(score()))
        result = lookup(ID, on_date=DATE, fetch=lambda *_: payload)
        self.assertEqual(result["status"], "found")
        self.assertEqual(result["record"], score())
        self.assertEqual(result["source"]["score_date"], DATE)
        self.assertEqual(result["source"]["sha256"], hashlib.sha256(payload).hexdigest())

    def test_not_scored_distinct_from_unavailable(self):
        self.assertEqual(lookup(ID, fetch=lambda *_: raw(response()))["status"], "not_scored")
        def unavailable(*_):
            raise URLError("offline")
        self.assertEqual(lookup(ID, fetch=unavailable)["status"], "source_unavailable")

    def test_rejects_bad_scores_dates_and_identity(self):
        for invalid in (score(epss="NaN"), score(epss="1.1"), score(epss=0.5),
                        score(percentile="-0.1"), score(date="2026-02-30"),
                        score(cve="CVE-2024-9999"), score(date="2026-01-02")):
            with self.subTest(invalid=invalid):
                self.assertEqual(lookup(ID, on_date=DATE, fetch=lambda *_: raw(response(invalid)))["status"],
                                 "source_unavailable")

    def test_incomplete_envelopes_and_bounds(self):
        for invalid in (dict(response(), total=1), dict(response(), offset=1),
                        dict(response(), status="ERROR"), dict(response(), total=False)):
            self.assertEqual(lookup(ID, fetch=lambda *_: raw(invalid))["status"], "source_unavailable")
        with patch("security_knowledge_core.epss.MAX_BYTES", 1):
            with self.assertRaises(ValueError):
                parse_response(b"{}", ID)

    def test_fixed_url_and_invalid_input(self):
        self.assertTrue(query_url(ID, DATE).endswith("?cve=" + ID + "&date=" + DATE))
        for identifier, on_date in (("../private", None), (ID, "today")):
            with self.assertRaises(ValueError):
                lookup(identifier, on_date=on_date, fetch=lambda *_: self.fail("unexpected network"))
        with patch("security_knowledge_core.epss.build_opener") as opener:
            mock = opener.return_value.open.return_value.__enter__.return_value
            mock.status = 200
            mock.geturl.return_value = "https://example.invalid"
            with self.assertRaises(ValueError):
                download(ID)
