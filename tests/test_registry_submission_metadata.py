"""Offline identity, licensing and transport checks for the registry submission."""
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
inferred_anger_or_yelling: bool = False


class RegistryMetadataTests(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((ROOT / "platforms/mcp_registry/registry_submission.server.json").read_text("utf-8"))

    def test_registry_identity(self):
        doc = self.doc
        brand = json.loads((ROOT / "governance/brand_tokens.json").read_text("utf-8"))
        self.assertEqual(doc["title"], "CompliAhead — AI Compliance Gate")
        self.assertEqual(doc["name"], "org.compliahead/compliahead")
        self.assertEqual(doc["version"], brand["version"])
        self.assertEqual(doc["websiteUrl"], "https://compliahead.org")
        self.assertEqual(doc["repository"]["url"], "https://github.com/jeffmichaeljohnson-tech/compliahead")

    def test_local_and_hosted_contracts(self):
        doc = self.doc
        self.assertEqual(len(doc["packages"]), 1)
        pkg = doc["packages"][0]
        self.assertEqual((pkg["registryType"], pkg["identifier"], pkg["version"]), ("pypi", "compliahead", doc["version"]))
        self.assertEqual(pkg["transport"], {"type": "stdio"})
        self.assertEqual(pkg["runtimeArguments"], [{"type": "positional", "value": value}
                         for value in ("-I", "-m", "compliahead_mcp.compliahead_mcp_server")])
        self.assertEqual(doc["remotes"], [{"type": "streamable-http", "url": "https://compliahead.org/mcp"}])
        self.assertLessEqual(len(doc["description"]), 100)
        text = doc["description"]
        self.assertTrue(text.startswith("Free read-only hosted MCP, no key."))
        for phrase in ("Apache-2.0 local package.", "No legal advice.", "Conformity not claimed"):
            self.assertIn(phrase, text)

    def test_public_profile_matches_submission(self):
        hosted = json.loads((ROOT / "platforms/mcp_registry/hosted.review.json").read_text("utf-8"))
        self.assertEqual(hosted["name"], self.doc["title"])
        self.assertEqual(hosted["mcp_endpoint"], self.doc["remotes"][0]["url"])
        self.assertEqual(hosted["auth"], {"type": "none"})
        self.assertIn("receives the text you submit", hosted["description"])
        self.assertEqual(self.doc["packages"][0]["runtimeHint"], "python3")
        self.assertEqual(self.doc["packages"][0]["registryBaseUrl"], "https://pypi.org")

    def test_icon_metadata(self):
        expected = [("icon-512.png", "image/png", "512x512"), ("icon-192.png", "image/png", "192x192"),
                    ("compliahead-icon-transparent.svg", "image/svg+xml", "any")]
        self.assertCountEqual(self.doc["icons"], [{"src": "https://compliahead.org/" + name, "mimeType": mime,
                               "sizes": [size]} for name, mime, size in expected])
