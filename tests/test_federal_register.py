"""Offline checks for the Federal Register final-rule metadata adapter."""
from email.message import Message
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap import federal_register


def rule(number="2026-00001", published="2026-01-02"):
    path_date = published.replace("-", "/")
    return {
        "document_number": number,
        "publication_date": published,
        "type": "Rule",
        "html_url": f"https://www.federalregister.gov/documents/{path_date}/{number}/example",
    }


class FederalRegisterTests(unittest.TestCase):
    def setUp(self):
        self.https = self.enterContext(patch.object(federal_register, "HTTPSConnection"))
        self.connection = self.https.return_value
        self.response = self.connection.getresponse.return_value.__enter__.return_value
        self.response.status = 200
        self.response.headers = Message()
        self.response.headers["Content-Type"] = "application/json; charset=utf-8"

    def set_results(self, results):
        self.response.read.return_value = json.dumps({"count": 99, "results": results}).encode()

    def test_fetch_requests_filtered_metadata_and_returns_sorted_records(self):
        older = rule()
        newer = rule("2026-00003", "2026-01-04")
        self.set_results([older, newer])
        rows = federal_register.fetch_ftc_rules()
        self.assertEqual(rows, [
            {"number": "2026-00003", "date": "2026-01-04", "url": newer["html_url"]},
            {"number": "2026-00001", "date": "2026-01-02", "url": older["html_url"]},
        ])
        self.assertIsNone(federal_register.validate_rules(rows))
        self.https.assert_called_once_with("www.federalregister.gov", timeout=10)
        self.connection.request.assert_called_once()
        self.connection.close.assert_called_once()
        method, target = self.connection.request.call_args.args
        self.assertEqual(method, "GET")
        split = urlsplit(target)
        self.assertEqual(split.path, "/api/v1/documents.json")
        self.assertEqual(parse_qs(split.query), {
            "conditions[agencies][]": ["federal-trade-commission"],
            "conditions[type][]": ["RULE"],
            "order": ["newest"],
            "per_page": ["20"],
            "fields[]": ["document_number", "publication_date", "type", "html_url"],
        })

    def test_invalid_remote_records_are_rejected(self):
        original = rule()
        link = original["html_url"]
        cases = (
            [], [original, original], [original] * 21, [None], [{}],
            [dict(original, type="Proposed Rule")],
            [dict(original, publication_date="2026-02-30")],
            [dict(original, publication_date="20260102")],
            [dict(original, document_number="2026-00002")],
            [dict(original, html_url=link.replace("https:", "http:"))],
            [dict(original, html_url=link.replace(".gov/", ".gov.example/"))],
            [dict(original, html_url=link.replace(".gov/", ".gov@elsewhere.example/"))],
            [dict(original, html_url=link.replace("/documents/", "/api/"))],
            [dict(original, html_url=link.replace("/01/02/", "/01/03/"))],
            [dict(original, html_url=link + "%2fother")],
            [dict(original, html_url=link + "?redirect=elsewhere")],
            [dict(original, html_url=link + "#fragment")],
        )
        for results in cases:
            with self.subTest(results=results):
                self.set_results(results)
                with self.assertRaises(ValueError):
                    federal_register.fetch_ftc_rules()

    def test_response_json_rejects_duplicate_keys_and_invalid_encoding(self):
        for body in (b'{"results": [], "results": []}',
                     b'{"results": [{"type": "Rule", "type": "Rule"}]}',
                     b'{"results": [], "score": NaN}', b'{"results": [}', b'\xff'):
            with self.subTest(body=body):
                self.response.read.return_value = body
                with self.assertRaises(ValueError):
                    federal_register.fetch_ftc_rules()

    def test_size_limit_and_unexpected_content_type(self):
        self.response.read.return_value = b"x" * (64 * 1024 + 1)
        with self.assertRaisesRegex(ValueError, "size limit"):
            federal_register.fetch_ftc_rules()
        self.response.read.assert_called_once_with(64 * 1024 + 1)
        self.response.headers.replace_header("Content-Type", "text/html")
        with self.assertRaisesRegex(ValueError, "content type"):
            federal_register.fetch_ftc_rules()

    def test_redirect_is_not_followed(self):
        self.response.status = 302
        self.response.headers["Location"] = "https://elsewhere.example/"
        with self.assertRaisesRegex(OSError, "HTTP 302"):
            federal_register.fetch_ftc_rules()
        self.https.assert_called_once()
        self.connection.request.assert_called_once()
        self.response.read.assert_not_called()

    def test_transport_error_is_reported(self):
        self.connection.request.side_effect = TimeoutError("timed out")
        with self.assertRaises(TimeoutError):
            federal_register.fetch_ftc_rules()
        self.connection.close.assert_called_once()

    def test_stored_rules_require_order_and_exact_shape(self):
        self.set_results([rule(), rule("2026-00003", "2026-01-04")])
        rows = federal_register.fetch_ftc_rules()
        for invalid in (None, [], rows[::-1], rows * 2, [dict(rows[0], type="Rule")]):
            with self.subTest(rows=invalid), self.assertRaises(ValueError):
                federal_register.validate_rules(invalid)
