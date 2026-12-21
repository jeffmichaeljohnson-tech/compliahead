"""Session boundaries in an isolated synthetic business launch."""
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from readiness import packaged_launch as rehearsal
from readiness import creator_launch as demo


class LaunchResumeTests(unittest.TestCase):
    def test_interrupted_receipt_stays_reserved_across_restart(self):
        with demo._scenario() as (_, studio, host, plans, access, asset, alternate):
            edits = tuple(rehearsal._update(plan) for plan in plans)
            reviewed = host.preflight(edits)
            self.assertEqual([row.decision.status for row in reviewed], ["eligible", "eligible"])
            recipient = Mock(side_effect=TimeoutError)
            _, pending = host.deliver_selected(edits, reviewed, {demo.SITE: recipient})
            self.assertEqual(pending.decision.status, "uncertain")
            recipient.assert_called_once_with(reviewed[1].delivery.release.envelope())

            reopened, fresh = rehearsal._restart(host.root, host.policy, access[demo.SITE])
            self.assertIsNot(reopened.connections, studio.connections)
            self.assertFalse(reopened.connections.background.view()["enabled"])
            replay = Mock(return_value=True)
            video, website = fresh.deliver_selected(edits, fresh.preflight(edits),
                                                    {demo.VIDEO: replay, demo.SITE: replay})
            self.assertEqual(video.decision.reasons, ("DESTINATION_PERMISSION_REQUIRED",))
            self.assertEqual(website.decision.reasons, ("ALREADY_RESERVED",))
            replay.assert_not_called()
            for original in (asset, alternate):
                self.assertEqual((host.root / original.name).read_bytes(), original.data)

    def test_reselected_destination_cannot_reuse_an_old_preview(self):
        with demo._scenario() as (_, studio, host, _, access, asset, _):
            old = rehearsal._selection(studio, "Website", asset.name)
            studio.connections.select(*demo.SITE, enabled=False)
            studio.connections.select(*demo.SITE, enabled=True)
            reopened, _ = rehearsal._restart(host.root, host.policy, access[demo.SITE])
            self.assertNotEqual(old, rehearsal._selection(reopened, "Website", asset.name))
            row, = demo._call(reopened, "launch-review", **old)["rows"]
            self.assertEqual((row["status"], row["reasons"]), ("held", ["ACCOUNT_CHANGED"]))

    def test_resume_does_not_accept_unavailable_as_a_credit_check(self):
        with demo._scenario() as (_, studio, host, plans, access, asset, _):
            download = rehearsal._download

            def unavailable(current, *args, **kwargs):
                if current is studio:
                    return download(current, *args, **kwargs)
                return 503, {}, b""

            with patch.object(rehearsal, "_download", unavailable), self.assertRaisesRegex(
                    ValueError, "interrupted export"):
                rehearsal._resume(studio, host, plans, access, asset)
