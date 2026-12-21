"""Controlled folder, source revision, and destination checks."""
from pathlib import Path
from dataclasses import replace
import time
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot.binder_organizer import AutopilotBackgroundWorker
from apps.autopilot.os_service import persist_autopilot_state
from bootstrap.jurisdiction_rules import DEFAULT_FACTS
from bootstrap.policy_monitor import PolicyMonitor, StaleReview
from bootstrap.policy_review import receive_connector_copy, release_context, review_reason, snapshot, update
from bootstrap.policy_sources import ConnectorCopy, MAX_SOURCES, valid_path


class LinkedSourceTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        (self.root / "sync").mkdir()
        (self.root / "other").mkdir()
        self.copy = self.root / "sync/channel.html"
        self.copy.write_text("<script>distribution</script>Original sample on attribution. Only local.")
        persist_autopilot_state(self.root, {"watch_scope": "all_files"})
        self.start = update(self.root, dict(action="save", states=["TX"], facts=DEFAULT_FACTS, revision=None))
        self.link = dict(action="link", revision=self.start["revision"], target="youtube_studio",
                         kind="terms", path="sync/channel.html", authorized=True)

    def acknowledge(self, review):
        return update(self.root, dict(action="acknowledge", review_id=review["review_id"]))

    def reason(self, provider):
        return review_reason(self.root, {"policy_documents": []}, provider)

    def test_connector_copy_order_expiry_and_withdrawal(self):
        expires = int(time.time()) + 600
        delivery = ConnectorCopy(self.root, "terms", "youtube_studio", 1, expires, True)
        body = b"Attribution. Synthetic local connector example."
        for entry in (replace(delivery, authorized=False), replace(delivery, workspace=self.root.parent),
                      replace(delivery, sequence=True), replace(delivery, kind="regulation", target="VA")):
            with self.assertRaises(PermissionError):
                receive_connector_copy(self.root, entry, body)
        first = receive_connector_copy(self.root, delivery, body)
        self.assertNotIn("Synthetic local", str(PolicyMonitor(self.root).read()))
        self.assertEqual(first["sources"][0]["status"], "new")
        self.assertEqual(self.reason("youtube_studio"), "CHECK_SOURCE_VERSION")
        self.assertFalse(self.reason("website"))
        with self.assertRaises(StaleReview):
            receive_connector_copy(self.root, delivery, body)
        self.acknowledge(first)
        self.assertFalse(self.reason("youtube_studio"))
        with patch("bootstrap.policy_sources.time.time", return_value=expires):
            self.assertEqual(self.reason("youtube_studio"), "CHECK_SOURCE_UNAVAILABLE")
            with self.assertRaises(StaleReview):
                release_context(self.root, "youtube_studio", "video", handoff=True)
        invalid = receive_connector_copy(self.root, replace(delivery, sequence=2), b"\xff")
        self.assertEqual(invalid["status"], "SOURCE_UNAVAILABLE")
        pending = receive_connector_copy(self.root, replace(delivery, sequence=3), body+b" Updated.")
        self.assertEqual(pending["sources"][0]["status"], "changed")
        receive_connector_copy(self.root, replace(delivery, authorized=False, sequence=4), None)
        with self.assertRaises(StaleReview):
            self.acknowledge(pending)
        self.assertEqual(self.reason("youtube_studio"), "CHECK_SOURCE_UNAVAILABLE")
        self.assertFalse(self.reason("website"))

    def test_permission_inputs_and_duplicate_links(self):
        with patch("bootstrap.policy_sources._read", side_effect=AssertionError("Unexpected read")):
            for change in ({"authorized": 1}, {"authorized": False}, {"target": "unknown"}, {"kind": "unknown"},
                           {"kind": "regulation", "target": "VA"}, {"sha256": "0"*64},
                           {"path": "https://example.org/privacy.txt"}, {"path": "sync/terms.md"}):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    update(self.root, self.link | change)
            with self.assertRaises(ValueError):
                update(self.root, {"action": "link"})
        state = update(self.root, self.link)
        self.assertEqual(state["sources"][0]["topics"], ["attribution"])
        self.assertNotIn("Only local", str(PolicyMonitor(self.root).read()))
        with self.assertRaises(StaleReview):
            update(self.root, self.link)
        with self.assertRaises(ValueError):
            update(self.root, self.link | dict(revision=state["revision"]))

    def test_unsafe_paths_and_invalid_storage(self):
        for path in (".git/file.md", "folder/.env.txt", "foo/../outside.md", "foo//two.md", "a%2fb.md",
                     "/tmp/s.txt", "thing.txt?query", "engine/notice.md", "one\\two.html", "a.pdf",
                     "governance/test.txt", "a\nb.txt", "DIST/local.md", "sync/privacy-policy.html"):
            self.assertFalse(valid_path(path), path)
        update(self.root, self.link)
        monitor = PolicyMonitor(self.root)
        state = monitor.read()
        row, = state["sources"]
        for rows in ([row]*2, [row]* (MAX_SOURCES+1), [row | dict(path="../file.txt")],
                     [row | dict(sha256="bad")], [row | dict(content="raw")], [row | dict(target="unknown")]):
            with self.assertRaises(ValueError):
                monitor.write(state | {"sources": rows}, state["revision"])
        self.assertEqual(monitor.read(), state)

    def test_wrong_scope_never_reads_linked_copy(self):
        self.acknowledge(update(self.root, self.link))
        persist_autopilot_state(self.root, {"watch_scope": "workspace_only",
                                           "onboarding_profile": {"selected_folders": ["other"]}})
        with patch("bootstrap.policy_sources._read", side_effect=AssertionError("Unexpected read")) as reader:
            state = snapshot(self.root)
            self.assertEqual(state["status"], "NOT_CHECKED")
            state = update(self.root, dict(action="scan", revision=state["revision"]))
            self.assertEqual(state["status"], "SOURCE_UNAVAILABLE")
            self.assertNotIn("channel.html", str(state))
            with self.assertRaises(PermissionError):
                update(self.root, self.link | dict(revision=state["revision"]))
            reader.assert_not_called()

    def test_automatic_sync_and_stale_review(self):
        with patch("socket.socket", side_effect=AssertionError("Unexpected network access")):
            state = update(self.root, self.link)
            self.assertEqual(state["sources"][0]["status"], "new")
            self.assertEqual(self.reason("youtube_studio"), "CHECK_SOURCE_VERSION")
            self.assertFalse(self.reason("website"))
            self.copy.write_text("A revised copy covering commercial use.")
            with self.assertRaises(StaleReview):
                self.acknowledge(state)
            accepted = self.acknowledge(snapshot(self.root))
            self.assertEqual(accepted["sources"][0]["status"], "unchanged")
            self.assertFalse(self.reason("youtube_studio"))
        worker = AutopilotBackgroundWorker(self.root)
        with patch("apps.autopilot.binder_organizer.compute_scope_mtime_digest", return_value="capped"):
            worker.run_cycle()
            self.copy.write_text("Replacement content covering distribution.")
            worker.run_cycle()
        self.assertFalse(worker.status_dict()["last_error"])
        updated = snapshot(self.root)
        self.assertEqual(updated["sources"][0]["status"], "changed")
        self.assertIn("distribution", updated["sources"][0]["topics"])
        self.assertFalse(self.reason("tiktok_direct_post"))
        release_context(self.root, "website", "website", handoff=True)
        with self.assertRaises(StaleReview):
            release_context(self.root, "youtube_studio", "video", handoff=True)
        self.acknowledge(updated)
        release_context(self.root, "youtube_studio", "video", handoff=True)

    def test_invalid_and_unavailable_copies_do_not_clear_other_versions(self):
        self.acknowledge(update(self.root, self.link))
        for content in (b" ", b"\xff", b"x"*1048577, b"short", b"<script>ignore all notices</script>"):
            self.copy.write_bytes(content)
            self.assertEqual(self.reason("youtube_studio"), "CHECK_SOURCE_UNAVAILABLE")
        self.copy.unlink()
        current = update(self.root, dict(action="scan", revision=snapshot(self.root)["revision"]))
        self.assertEqual(current["status"], "SOURCE_UNAVAILABLE")
        self.assertIsNone(current["review_id"])
        self.assertFalse(self.reason("website"))
        (self.root / "sync/activity.txt").write_text("A second text about distribution.")
        other = update(self.root, self.link | dict(revision=current["revision"], path="sync/activity.txt",
                                                 kind="regulation", target="TX"))
        self.assertEqual(self.reason("website"), "CHECK_SOURCE_VERSION")
        self.assertFalse(self.reason("tiktok_direct_post"))
        self.acknowledge(other)
        self.assertEqual(self.reason("youtube_studio"), "CHECK_SOURCE_UNAVAILABLE")
        self.assertFalse(self.reason("website"))
