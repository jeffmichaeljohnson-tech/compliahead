"""Exercise folder selection, policy changes and publication decisions on temporary data."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot.binder_organizer import AutopilotBackgroundWorker
from apps.autopilot.os_service import persist_autopilot_state
from bootstrap.jurisdiction_rules import DEFAULT_FACTS
from bootstrap.policy_monitor import PolicyMonitor, StaleReview
from bootstrap.policy_review import release_context, review_reason, snapshot, update
from bootstrap.repo_recon import scan_target_project


class PolicyReviewTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.site = self.root / "site"
        self.site.mkdir()
        self.other = self.root / "other"
        self.other.mkdir()
        self.path = self.site / "privacy.md"
        self.path.write_text("Example site effective date. Unique sample text.", encoding="utf-8")
        self.provider = self.site / "policies/platforms/youtube_studio/terms.md"
        self.provider.parent.mkdir(parents=True)
        self.provider.write_text("Review attribution for commercial use", encoding="utf-8")
        (self.other / "terms.txt").write_text("Unselected sample", encoding="utf-8")
        self.save = dict(action="save", revision=None, states=["CA", "OR", "DC"], facts=DEFAULT_FACTS)

    def select(self, folder="site"):
        persist_autopilot_state(self.root, {"watch_scope": "workspace_only",
                                           "onboarding_profile": {"selected_folders": [folder]}})

    def confirm(self, state):
        return update(self.root, {"action": "acknowledge", "review_id": state["review_id"]})

    def test_no_automatic_scope_and_no_folder_expansion(self):
        with patch("bootstrap.policy_review.scan_target_project", side_effect=AssertionError):
            self.assertEqual(snapshot(self.root)["status"], "NO_FOLDERS")
            with self.assertRaises(PermissionError):
                update(self.root, self.save)
        self.select()
        state = update(self.root, self.save)
        self.assertEqual(len(state["documents"]), 2)
        self.assertEqual(state["unsupported"], [])
        self.assertEqual(sum(row.get("jurisdiction") == "DC" for row in state["guidance"]), 2)
        self.assertIn("OR", [row.get("jurisdiction") for row in state["guidance"]])
        self.assertIn("credit wording", str(state["guidance"]))
        self.assertNotIn("Unique sample text", str(state))
        self.assertNotIn("Unique sample text", str(PolicyMonitor(self.root).read()))
        self.select("other")
        self.assertEqual(snapshot(self.root)["documents"], [])
        with self.assertRaises(StaleReview):
            self.confirm(state)
        current = update(self.root, dict(action="scan", revision=state["revision"]))
        self.assertEqual([row["path"] for row in current["documents"]], ["other/terms.txt"])

    def test_manual_acknowledgment_never_covers_a_later_edit(self):
        self.select()
        state = update(self.root, self.save)
        self.path.write_text("An updated version", encoding="utf-8")
        with self.assertRaises(StaleReview):
            self.confirm(state)
        latest = snapshot(self.root)
        self.assertNotEqual(state["review_id"], latest["review_id"])
        accepted = self.confirm(latest)
        self.assertEqual(accepted["status"], "OBSERVED")
        self.assertIsNone(accepted["review_id"])
        with self.assertRaises(StaleReview):
            self.confirm(latest)
        with self.assertRaises(StaleReview):
            update(self.root, self.save)
        self.assertEqual(self.path.read_text(encoding="utf-8"), "An updated version")

    def test_repeated_worker_scans_never_acknowledge_changes(self):
        self.select()
        self.confirm(update(self.root, self.save))
        worker = AutopilotBackgroundWorker(self.root)
        self.path.write_text("Changed", encoding="utf-8")
        worker.run_cycle()
        self.assertFalse(worker.status_dict()["last_error"])
        self.assertEqual(snapshot(self.root)["status"], "REVIEW")
        (self.site / "extra.py").write_text("sample = 2", encoding="utf-8")
        worker.run_cycle()
        self.assertEqual(snapshot(self.root)["status"], "REVIEW")
        self.path.write_bytes(b"\xff")
        worker.run_cycle()
        self.assertEqual(snapshot(self.root)["status"], "INCOMPLETE")
        self.assertIsNone(snapshot(self.root)["review_id"])
        self.path.unlink()
        worker.run_cycle()
        latest = snapshot(self.root)
        self.assertIn("removed", [d["event"] for d in latest["documents"]])
        self.assertEqual(self.confirm(latest)["status"], "OBSERVED")

    def test_unknown_provider_id_never_excludes_a_changed_document(self):
        persist_autopilot_state(self.root, {"watch_scope": "all_files"})
        state = self.confirm(update(self.root, self.save))
        sample = self.provider.parent.parent / "youtube-stdio" / "terms.md"
        sample.parent.mkdir()
        sample.write_text("Sample for an unrecognized provider.", encoding="utf-8")
        recon = scan_target_project(self.root)
        for destination in ("website", "youtube_studio", "tiktok_direct_post"):
            self.assertEqual(review_reason(self.root, recon, destination), "CHECK_POLICY_VERSION")
        pending = update(self.root, dict(action="scan", revision=state["revision"]))
        self.assertIn("Unknown provider ID", str(pending["guidance"]))
        self.confirm(pending)
        self.assertEqual(review_reason(self.root, recon, "website"), "")

    def test_all_files_worker_uses_active_scope_after_folder_selection(self):
        persist_autopilot_state(self.root, {"watch_scope": "all_files",
                                           "onboarding_profile": {"selected_folders": ["site"]}})
        self.confirm(update(self.root, self.save))
        (self.other / "terms.txt").write_text("Changed outside the previous selection.", encoding="utf-8")
        AutopilotBackgroundWorker(self.root).run_cycle()
        self.assertEqual(snapshot(self.root)["status"], "REVIEW")

    def test_handoff_rechecks_relevant_versions_only(self):
        persist_autopilot_state(self.root, {"watch_scope": "all_files"})
        self.confirm(update(self.root, self.save))
        self.provider.write_text("Replacement provider terms.", encoding="utf-8")
        release_context(self.root, "website", "website", handoff=True)
        with self.assertRaises(StaleReview):
            release_context(self.root, "youtube_studio", "video", handoff=True)
        self.path.unlink()
        with self.assertRaises(StaleReview):
            release_context(self.root, "website", "website", handoff=True)

    def test_unreviewed_provider_change_only_affects_matching_destination(self):
        persist_autopilot_state(self.root, {"watch_scope": "all_files"})
        self.confirm(update(self.root, self.save))
        before = release_context(self.root, "website", "website")
        self.provider.write_text("New attribution terms.", encoding="utf-8")
        recon = scan_target_project(self.root)
        self.assertEqual(review_reason(self.root, recon, "youtube_studio"), "CHECK_POLICY_VERSION")
        self.assertEqual(review_reason(self.root, recon, "website"), "")
        self.assertEqual(review_reason(self.root, recon, "tiktok_direct_post"), "")
        self.assertEqual(review_reason(self.root, recon), "CHECK_POLICY_VERSION")
        state = update(self.root, dict(action="scan", revision=snapshot(self.root)["revision"]))
        self.confirm(state)
        self.assertEqual(release_context(self.root, "website", "website"), before)
        self.path.write_text("Changed project notice", encoding="utf-8")
        self.assertEqual(review_reason(self.root, scan_target_project(self.root), "website"), "CHECK_POLICY_VERSION")
