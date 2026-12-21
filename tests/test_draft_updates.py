"""Exercise account-specific automatic credit previews in a temporary project."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot.draft_updates import additions, preview_updates
from apps.autopilot.os_service import persist_autopilot_state
from tests.test_launch_review import LaunchProject


class DraftUpdates(LaunchProject, unittest.TestCase):
    def updates(self, **changes):
        request = self.selection | {"software": []} | changes
        result = preview_updates(self.connections, **request)
        self.assertEqual(set(result), {"updates", "preview_only"})
        self.assertTrue(result["preview_only"])
        self.assertNotIn(self.selection["draft"], str(result))
        self.project.sender.assert_not_called()
        return result["updates"]

    def test_account_specific_additions_never_change_originals(self):
        self.project.host.reset_mock()
        self.library.record(replace(self.evidence, destination=self.site[0], account=self.site[1],
                                    uses=frozenset({"website"}), attribution="For site"))
        before = self.library.index()
        results = self.updates()
        self.assertEqual([r["append"] for r in results], ["\n\nSample score", "\n\nFor site"])
        self.assertEqual([r["id"] for r in results], [self.video, self.web])
        for row in results:
            corrected = self.selection["draft"] + row["append"]
            self.assertEqual(self.updates(accounts=[row["id"]], draft=corrected), [])
        self.assertEqual(self.library.index(), before)
        self.assertEqual((self.root / self.asset.name).read_bytes(), self.asset.data)
        self.project.host.assert_not_called()

    def test_empty_text_and_exact_line_match(self):
        row, = self.updates(draft="")
        self.assertEqual(row["append"], "Sample score")
        self.assertEqual(self.updates(draft="Other\r\nSample score\r\n"), [])
        self.assertEqual(len(self.updates(draft="Sample score fragment")), 1)

    def test_recheck_after_undo_respects_withdrawal_and_expiry(self):
        self.assertEqual(len(self.updates()), 1)
        self.library.withdraw(self.evidence)
        self.assertEqual(self.updates(), [])
        self.library.record(replace(self.evidence, expires_at=datetime.now(timezone.utc) - timedelta(minutes=1)))
        self.assertEqual(self.updates(), [])

    def test_scope_policy_and_unavailable_checks_do_not_make_updates(self):
        with patch("bootstrap.launch_review.release_context", return_value=("v1", ("CHECK",))):
            self.assertEqual(self.updates(), [])
        with patch("bootstrap.launch_review.evaluate_project_publish_readiness", side_effect=OSError):
            self.assertEqual(self.updates(), [])
        persist_autopilot_state(self.root, dict(watch_scope="workspace_only", onboarding_profile={}))
        self.assertEqual(self.updates(), [])

    def test_reselected_destination_or_modified_file_discards_update(self):
        self.connections.select(*self.project.channel, enabled=False)
        self.connections.select(*self.project.channel, enabled=True)
        self.assertEqual(self.updates(), [])
        (self.root / self.asset.name).write_bytes(b"changed")
        self.assertEqual(self.updates(), [])

    def test_export_consistent_multiline_correction(self):
        review = self.review()
        row = review["rows"][0]
        row["missing"] = ["Sample score\nSecond line", "Second line"]
        update, = additions(review, "Original")
        self.assertEqual(update["append"], "\n\nSample score\nSecond line")
        with self.assertRaises(ValueError):
            additions(dict(review, preview_only=False), "Original")
