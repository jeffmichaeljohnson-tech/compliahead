"""Exercise the fixed website API without connecting to a website."""
import json
from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap import website_monitor as api


class WebsiteAPITests(unittest.TestCase):
    origin = "https://creator.example"
    site = "a"*32
    hashes = dict(terms_sha256="b"*64, privacy_sha256="c"*64)

    def test_exact_origin_and_address(self):
        self.assertEqual(api.canonical_site(self.origin), "creator.example")
        for value in ("http://site.example", "https://user@site.example", self.origin+"/path",
                      "https://localhost", "https://site.internal", self.origin+":443", "https://127.0.0.1"):
            with self.assertRaises(ValueError):
                api.canonical_site(value)
        with patch.object(socket, "getaddrinfo") as resolve:
            def addr(ip):
                return (socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))
            public = addr("8.8.8.8")
            resolve.return_value = [public]
            self.assertEqual(api._address("creator.example"), public)
            for value in ("127.0.0.1", "169.254.169.254", "10.0.0.1", "::1", "::ffff:127.0.0.1",
                          "64:ff9b::7f00:1", "fc00::1", "224.0.0.1"):
                resolve.return_value = [public, addr(value)]
                with self.assertRaises(ValueError):
                    api._address("creator.example")

    def test_pinned_connection_and_hostname(self):
        client = api._SiteConnection("creator.example", timeout=8)
        with patch.object(api, "_address", return_value=(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                          ("8.8.8.8", 443))), patch.object(socket, "socket") as factory, \
                patch.object(client._context, "wrap_socket") as tls:
            client.connect()
            raw = factory.return_value.__enter__.return_value
            raw.connect.assert_called_once_with(("8.8.8.8", 443))
            tls.assert_called_once_with(raw, server_hostname="creator.example")

    def test_enrollment_and_content_validation(self):
        body = dict(version=1, site_id=self.site, **self.hashes)
        with patch.object(api, "_SiteConnection") as factory:
            client = factory.return_value
            response = client.getresponse.return_value
            response.status = 200
            response.getheader.side_effect = lambda name, default: "application/json" if name == "Content-Type" else default
            response.read.return_value = json.dumps(body).encode()
            self.assertEqual(api.fetch_manifest(self.origin, self.site), self.hashes)
            self.assertEqual(client.request.call_args.args, ("GET", "/.well-known/compliahead.json"))
            response.read.assert_called_once_with(4097)
            client.close.assert_called_once()
            for changes in (dict(site_id="d"*32), dict(terms_sha256="a"), dict(version=True), dict(other=True)):
                response.read.return_value = json.dumps(body | changes).encode()
                with self.assertRaises(ValueError):
                    api.fetch_manifest(self.origin, self.site)
            for raw in (b" " * 4097, b'{"version":1,' + json.dumps(body).encode()[1:]):
                response.read.return_value = raw
                with self.assertRaises(ValueError):
                    api.fetch_manifest(self.origin, self.site)
            response.read.return_value = json.dumps(body).encode()
            response.status = 302
            with self.assertRaises(ValueError):
                api.fetch_manifest(self.origin, self.site)

    def test_ambiguous_and_provider_copies(self):
        docs = {"terms.md": "b"*64, "privacy.md": "c"*64, "policies/platforms/sample/privacy.md": "f"*64}
        self.assertTrue(api.matches(self.hashes, docs))
        self.assertFalse(api.matches(self.hashes, docs | {"app/terms.md": "d"*64}))
        self.assertIsNone(api.local_hashes({"terms.md": "b"*64}))
