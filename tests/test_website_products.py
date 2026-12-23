"""Notice grouping and reversible setup, using synthetic documents and providers."""
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot import live_monitor as live
from bootstrap import monitor_settings, policy_review, website_monitor, website_products as products, website_setup
from bootstrap.policy_monitor import StaleReview
from tests.test_website_setup import SetupProject


class Groups(unittest.TestCase):
    root = {"app/terms/page.tsx": "a"*64, "app/privacy/page.tsx": "b"*64}
    nested = {"public/studio/privacy-policy/index.html": "c"*64}
    extra = {"public/studio/terms/index.html": "d"*64}
    site = "e"*32

    def test_isolate_routes_without_inheriting_terms(self):
        docs = self.root | self.nested | {"policies/platforms/sample/terms.md": "f"*64}
        data = products.local_hashes(docs)
        self.assertEqual(len(data["products"]), 2)
        self.assertEqual(products.local_hashes(dict(reversed(list(docs.items())))), data)
        self.assertNotIn("studio", json.dumps(data))
        main, child = products.describe(docs, data)
        self.assertEqual([main["route"], child["route"]], ["", "studio"])
        self.assertEqual(main["privacy"]["status"], "current")
        self.assertEqual(child["terms"], dict(status="missing", paths=[]))
        self.assertEqual(child["privacy"]["status"], "current")
        self.assertFalse(products.matches(data, docs))
        self.assertFalse(products.matches(products.local_hashes(self.root), docs))

    def test_terms_and_conditions_routes_stay_with_their_product(self):
        for rel in ("public/studio/terms-and-conditions/index.html",
                    "app/studio/terms-and-conditions/page.tsx",
                    "public/studio/TERMS_AND_CONDITIONS.html"):
            with self.subTest(rel=rel):
                docs = self.root | self.nested | {rel: "e"*64}
                main, child = products.describe(docs)
                self.assertEqual(main["terms"]["paths"], ["app/terms/page.tsx"])
                self.assertEqual(child["terms"]["paths"], [rel])
                self.assertTrue(products.matches(products.local_hashes(docs), docs))
                self.assertIsNone(products.local_hashes(docs | self.extra))
        unrelated = {"policies/platforms/sample/terms-and-conditions.md": "e"*64,
                     "public/studio/terms-and-conditions-notes.md": "a"*64}
        self.assertEqual(products.describe(self.root | self.nested | unrelated)[1]["terms"]["status"], "missing")

    def test_changes_removals_and_swapped_products(self):
        docs = self.root | self.nested | self.extra
        hashes = products.local_hashes(docs)
        self.assertTrue(products.matches(hashes, docs))
        self.assertFalse(products.matches(hashes, self.root))
        changed = docs | {next(iter(self.nested)): "5"*64}
        main, child = products.describe(changed, hashes)
        self.assertEqual(main["privacy"]["status"], "current")
        self.assertEqual(child["privacy"]["status"], "changed")
        self.assertFalse(products.matches(hashes, changed))
        a, b = hashes["products"]
        self.assertFalse(products.matches({"products": {a: hashes["products"][b], b: hashes["products"][a]}}, docs))

    def test_ambiguous_same_product_and_invalid_paths(self):
        docs = self.root | self.nested | {"public/studio/privacy.html": "f"*64}
        self.assertIsNone(products.local_hashes(docs))
        self.assertEqual(products.describe(docs)[1]["privacy"]["status"], "ambiguous")
        for name in ("../terms.md", "/privacy.md", "public//terms.md", "public/../app/privacy.md"):
            with self.assertRaises(ValueError):
                products.local_hashes({name: "c"*64})

    def test_independent_app_roots_and_nested_legal_pages(self):
        docs = {"apps/one/src/app/legal/terms/page.tsx": "1"*64,
                "apps/one/public/privacy/index.html": "2"*64,
                "apps/two/pages/privacy.tsx": "3"*64}
        rows = products.describe(docs)
        self.assertEqual([row["route"] for row in rows], ["apps/one", "apps/two"])
        self.assertEqual(rows[1]["terms"]["status"], "missing")
        self.assertEqual(rows[0]["terms"]["status"], "local")

    def test_bounded_manifest_and_legacy_compatibility(self):
        docs = {f"public/p{i}/{k}.html": "f"*64 for i in range(products.MAX_PRODUCTS)
                for k in ("terms", "privacy")}
        self.assertLessEqual(len(website_setup._bytes(products.manifest(self.site, products.local_hashes(docs)))), 4096)
        self.assertIsNone(products.local_hashes(docs | self.root))
        self.assertEqual(products.manifest(self.site, products.local_hashes(self.root)),
                         dict(version=1, site_id=self.site, terms_sha256="a"*64, privacy_sha256="b"*64))

    def test_validate_transport_without_following_external_values(self):
        data = products.local_hashes(self.root | self.nested)
        expected = products.manifest(self.site, data)
        with patch.object(website_monitor, "_SiteConnection") as factory:
            reply = factory.return_value.getresponse.return_value
            reply.status = 200
            reply.getheader.side_effect = lambda key, default: "application/json" if key == "Content-Type" else default
            reply.read.return_value = json.dumps(expected).encode()
            def receive():
                return website_monitor.fetch_manifest("https://site.example", self.site)
            self.assertEqual(receive(), data)
            for change in (dict(site_id="0"*32), dict(version=True), dict(products={}),
                           dict(products={"bad": {"terms_sha256": "a"*64}}),
                           dict(products={"b"*64: {"href": "a"*64}}),
                           dict(products={"b"*64: {"terms_sha256": False}}),
                           dict(terms_sha256="b"*64)):
                reply.read.return_value = json.dumps(expected | change).encode()
                with self.assertRaises(ValueError):
                    receive()


@unittest.skipUnless(os.name == "posix", "Needs directory descriptors")
class ProductSetup(SetupProject, unittest.TestCase):
    def add_notice(self):
        privacy = self.public / "studio" / "privacy-policy" / "index.html"
        privacy.parent.mkdir(parents=True)
        privacy.write_text("Example application privacy notice.")
        return privacy

    def scan(self):
        return policy_review.update(self.root, dict(action="scan", revision=self.policy["revision"]))

    def test_newly_recognized_product_terms_need_fresh_review(self):
        self.add_notice()
        self.accept(self.scan())
        prior = self.change("site_download")["manifest"]
        terms = self.public / "studio" / "terms-and-conditions" / "index.html"
        terms.parent.mkdir()
        terms.write_text("Terms for the sample Studio product.")
        with self.assertRaises(StaleReview):
            self.change("site_download")
        updated = self.scan()
        view = live.snapshot(self.root)
        self.assertFalse(view["setup"]["can_download"])
        self.assertEqual(view["products"][1]["terms"]["paths"], ["public/studio/terms-and-conditions/index.html"])
        self.accept(updated)
        current = self.change("site_download")["manifest"]
        docs = policy_review.website_documents(self.root)
        self.assertEqual(len(docs), 4)
        self.assertFalse(products.matches(prior, docs))
        self.assertTrue(products.matches(current, docs))
        self.assertFalse(self.target.exists())

    def test_review_required_and_undo_restores_legacy_bytes(self):
        self.change("site_prepare")
        old = self.target.read_bytes()
        privacy = self.add_notice()
        with self.assertRaises(StaleReview):
            self.change("site_download")
        scan = self.scan()
        with self.assertRaises(PermissionError):
            self.change("site_prepare")
        self.assertFalse(live.snapshot(self.root)["setup"]["can_download"])
        self.accept(scan)
        planned = self.change("site_download")["manifest"]
        self.assertEqual(planned["version"], 2)
        self.assertEqual(len(planned["products"]), 2)
        self.change("site_prepare")
        self.assertEqual(json.loads(self.target.read_bytes()), planned)
        self.assertNotIn("studio", self.target.read_text())
        self.change("site_undo")
        self.assertEqual(self.target.read_bytes(), old)
        self.assertTrue(privacy.is_file())

    def test_per_product_observations_and_no_stale_status_after_stop(self):
        self.add_notice()
        self.accept(self.scan())
        view = live.snapshot(self.root)
        self.fetch.assert_not_called()
        self.fetch.side_effect = None
        self.fetch.return_value = view["site"]["template"]
        updated = live.update(self.root, dict(action="site_check", revision=view["revision"]))
        main, nested = updated["products"]
        self.assertEqual(main["terms"]["status"], "current")
        self.assertEqual(nested["privacy"]["status"], "current")
        self.assertEqual(nested["terms"]["status"], "missing")
        self.assertTrue(monitor_settings.website_check(self.root, "website", policy_review.website_documents(self.root))[0])
        paused = live.update(self.root, dict(action="site_stop", revision=updated["revision"]))
        self.assertEqual(paused["products"][0]["terms"]["status"], "local")
        self.assertNotIn("products", monitor_settings.load(self.root)["site"])
