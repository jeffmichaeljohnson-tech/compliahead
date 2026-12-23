"""Isolated workspace tests for the reversible website file."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot import live_monitor as live
from apps.autopilot.os_service import persist_autopilot_state
from bootstrap import monitor_settings, policy_review, website_setup
from bootstrap.creator_connections import CreatorConnections
from bootstrap.jurisdiction_rules import DEFAULT_FACTS
from bootstrap.policy_monitor import StaleReview


class SetupProject:
    def setUp(self):
        root = self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.origin = "https://creator.example"
        self.public = root / "public"
        self.public.mkdir()
        self.target = self.public / ".well-known" / "compliahead.json"
        self.terms = root / "terms.md"
        self.terms.write_text("Example terms for a sample website.")
        (root / "privacy.md").write_text("Example local privacy notice for a sample website.")
        persist_autopilot_state(root, {"installed": False, "watch_scope": "all_files"})
        result = policy_review.update(root, dict(action="save", states=[], facts=DEFAULT_FACTS, revision=None))
        self.accept(result)
        self.connections = CreatorConnections(root)
        self.connections.select("website", self.origin, enabled=True)
        self.fetch = self.enterContext(patch("bootstrap.website_monitor.fetch_manifest", side_effect=AssertionError))
        self.initial = live.update(root, dict(action="site_enable", origin=self.origin, authorized=True, revision=None))

    def accept(self, result):
        self.policy = policy_review.update(self.root, dict(action="acknowledge", review_id=result["review_id"]))

    def request(self, action, view=None):
        view = view or live.snapshot(self.root)
        return dict(action=action, revision=view["revision"], setup_revision=view["setup"]["revision"])

    def change(self, action, view=None):
        return live.update(self.root, self.request(action, view))


@unittest.skipUnless(os.name == "posix", "Directory descriptor setup requires POSIX")
class WebsiteSetupTests(SetupProject, unittest.TestCase):
    def test_agent_retry_requires_successful_enrollment_and_current_selection(self):
        from platforms.agent_ecosystems.openai_agents_guardrail import OpenAIAgentsNomosGuardrail
        host = OpenAIAgentsNomosGuardrail(self.root, gate=object())
        with self.assertRaises(PermissionError):
            host.retry_policy_check("REFRESH_SITE")
        self.fetch.assert_not_called()
        self.fetch.side_effect = None
        self.fetch.return_value = self.initial["site"]["template"]
        active = live.update(self.root, dict(action="site_check", revision=self.initial["revision"]))
        with patch("time.time", return_value=active["site"]["checked_at"]+172801):
            result = host.retry_policy_check("REFRESH_SITE")
            self.assertEqual(result["monitoring"]["website"], "current")
            self.assertNotIn(self.origin, str(result))
        self.connections.select("website", self.origin, enabled=False)
        with self.assertRaises(PermissionError):
            host.retry_policy_check("REFRESH_SITE")
        self.assertEqual(self.fetch.call_count, 2)

    def test_create_revise_restore_remove(self):
        self.assertEqual(self.initial["setup"]["status"], "ready")
        self.assertFalse(self.target.parent.exists())
        download = self.change("site_download")["manifest"]
        self.assertFalse(self.target.exists())
        first = self.change("site_prepare")
        self.assertTrue(first["setup"]["can_undo"])
        self.assertEqual(first["setup"]["status"], "installed")
        original = self.target.read_bytes()
        self.assertEqual(json.loads(original), download)
        self.assertEqual(download, dict(version=1, site_id=first["site"]["site_id"], **first["site"]["template"]))
        self.assertEqual(first["site"]["status"], "pending")
        self.terms.write_text("Revised sample terms for the same site.")
        with self.assertRaises(StaleReview):
            self.change("site_download")
        scan = policy_review.update(self.root, dict(action="scan", revision=self.policy["revision"]))
        self.assertEqual(live.snapshot(self.root)["setup"]["status"], "review")
        with self.assertRaises(PermissionError):
            self.change("site_prepare")
        self.accept(scan)
        self.assertEqual(live.snapshot(self.root)["setup"]["status"], "update")
        latest = self.change("site_prepare")
        self.assertNotEqual(self.target.read_bytes(), original)
        self.assertEqual(self.change("site_undo", latest)["setup"]["status"], "update")
        self.assertEqual(self.target.read_bytes(), original)
        self.assertEqual(self.change("site_undo")["setup"]["status"], "ready")
        self.assertFalse(self.target.exists())
        self.assertEqual(self.terms.read_text(), "Revised sample terms for the same site.")

    def test_existing_file_is_never_adopted(self):
        desired = self.change("site_download")["manifest"]
        self.target.parent.mkdir()
        self.target.write_bytes(website_setup._bytes(desired))
        self.assertEqual(live.snapshot(self.root)["setup"]["status"], "conflict")
        for action in ("site_prepare", "site_undo"):
            with self.assertRaises(StaleReview):
                self.change(action)
        self.assertEqual(json.loads(self.target.read_bytes()), desired)

    def test_creator_edits_are_preserved(self):
        installed = self.change("site_prepare")
        self.target.write_text("Sample creator edit")
        with self.assertRaises(StaleReview):
            self.change("site_undo", installed)
        self.assertEqual(self.target.read_text(), "Sample creator edit")
        self.assertFalse(live.snapshot(self.root)["setup"]["can_undo"])

    def test_stopped_site_can_be_undone_without_reenabling(self):
        result = self.change("site_prepare")
        paused = live.update(self.root, dict(action="site_stop", revision=result["revision"]))
        self.assertIsNone(paused["site"])
        self.assertTrue(paused["setup"]["can_undo"])
        self.assertIsNone(self.change("site_undo")["setup"])
        self.assertFalse(self.target.exists())
        self.assertEqual(monitor_settings.load(self.root)["site"]["status"], "off")

    def test_ambiguous_folders_and_managed_project_offer_download(self):
        (self.root / "static").mkdir()
        self.assertEqual(live.snapshot(self.root)["setup"]["status"], "unsupported")
        self.public.rmdir()
        self.assertEqual(live.snapshot(self.root)["setup"]["path"], "static/.well-known/compliahead.json")
        (self.root / ".nomos42_data/anchors").mkdir()
        (self.root / ".nomos42_data/anchors/fim_anchor.json").write_text("{}")
        setup = live.snapshot(self.root)["setup"]
        self.assertEqual(setup["status"], "protected")
        self.assertTrue(setup["can_download"])
        self.assertIn("manifest", self.change("site_download"))
        with self.assertRaises(StaleReview):
            self.change("site_prepare")

    def test_stale_project_folder_and_unreviewed_edits(self):
        self.public.rename(self.root / "static")
        with self.assertRaises(StaleReview):
            self.change("site_prepare", self.initial)
        self.terms.write_text("Later text that was never checked.")
        with self.assertRaises(StaleReview):
            self.change("site_prepare")
        self.assertFalse((self.root / "static/.well-known").exists())

    def test_authorization_and_scope_are_rechecked(self):
        self.connections.select("website", self.origin, enabled=False)
        with self.assertRaises(StaleReview):
            self.change("site_prepare", self.initial)
        persist_autopilot_state(self.root, {"watch_scope": "workspace_only",
                                           "onboarding_profile": {"selected_folders": ["public"]}})
        with self.assertRaises(StaleReview):
            self.change("site_download", self.initial)
        self.assertFalse(self.target.exists())

    def test_failed_record_save_restores_absence(self):
        with patch("bootstrap.monitor_settings.save", side_effect=OSError):
            with self.assertRaises(OSError):
                self.change("site_prepare")
        self.assertFalse(self.target.exists())

    def test_disconnect_during_download_prevents_export(self):
        def disconnect(root, applies):
            self.connections.select("website", self.origin, enabled=False)
            return self.policy_documents
        self.policy_documents = policy_review.website_documents(self.root)
        with patch("bootstrap.policy_review.current_policy_digests", side_effect=disconnect):
            with self.assertRaises(StaleReview):
                self.change("site_download")

    def test_monitor_refresh_during_undo_preserves_prior_file_and_allows_retry(self):
        installed = self.change("site_prepare")
        before = self.target.read_bytes()
        save = monitor_settings.save
        def concurrent(root, data):
            if data["setup"] is None:
                save(root, monitor_settings.load(root))
            return save(root, data)
        with patch("bootstrap.monitor_settings.save", side_effect=concurrent):
            with self.assertRaises(StaleReview):
                self.change("site_undo", installed)
        self.assertEqual(self.target.read_bytes(), before)
        self.assertTrue(live.snapshot(self.root)["setup"]["can_undo"])
        self.change("site_undo")
        self.assertFalse(self.target.exists())

    def test_concurrent_request_cannot_undo_later_output(self):
        prepare = self.request("site_prepare")
        result = live.update(self.root, prepare)
        with self.assertRaises(StaleReview):
            live.update(self.root, prepare)
        self.assertTrue(self.target.exists())
        self.assertEqual(live.snapshot(self.root), result)

    def test_invalid_record_or_ambiguous_links_prevent_edits(self):
        with self.assertRaises(ValueError):
            website_setup.validate_receipt(dict(directory="../local"))
        with patch("bootstrap.website_setup._read", side_effect=PermissionError):
            self.target.parent.mkdir()
            self.assertEqual(live.snapshot(self.root)["setup"]["status"], "conflict")
            with self.assertRaises(StaleReview):
                self.change("site_prepare")
        self.assertFalse(self.target.exists())
