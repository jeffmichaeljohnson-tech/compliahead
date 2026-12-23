"""Local host observation tests use a synthetic session only."""
from dataclasses import replace
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot.live_monitor import studio_loop
from bootstrap.creator_connections import Access, CreatorConnections
from bootstrap.release_decision import Release


class DestinationMonitorTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.key = ("threads", "demo")
        self.access = Access(*self.key, "sample", "creator", "rev", int(time.time()) + 900, "publish",
                             frozenset({"general"}), frozenset({"public", "private"}))
        self.host = Mock(return_value=(self.access,), local_only=True)
        self.registry = CreatorConnections(self.root, self.host)
        self.monitor = self.registry.background
        self.registry.select(*self.key, enabled=True)

    def start(self):
        self.monitor.start(authorized=True, revision=self.monitor.view()["revision"])

    def test_explicit_host_and_session_opt_in(self):
        self.monitor.refresh()
        self.assertFalse(self.monitor.view()["enabled"])
        revision = self.monitor.view()["revision"]
        for auth in (False, 1, "true"):
            with self.assertRaises(ValueError):
                self.monitor.start(authorized=auth, revision=revision)
        self.host.local_only = False
        self.assertFalse(self.monitor.view()["available"])
        with self.assertRaises(ValueError):
            self.start()
        self.host.local_only = True
        self.registry.source = Mock(return_value=(), local_only=True)
        with self.assertRaises(ValueError):
            self.monitor.start(authorized=True, revision=revision)
        self.registry.source.assert_not_called()
        self.registry.source = self.host
        revision = self.monitor.view()["revision"]
        self.registry.select(*self.key, enabled=False)
        self.registry.select("instagram", "demo", enabled=True)
        self.assertFalse(self.monitor.view()["available"])
        self.registry.select(*self.key, enabled=True)
        with self.assertRaises(ValueError):
            self.monitor.start(authorized=True, revision=revision)
        self.host.assert_not_called()
        self.start()
        self.assertFalse(CreatorConnections(self.root, self.host).background.view()["enabled"])

    def test_host_revocation_and_narrowed_scope(self):
        self.start()
        self.assertEqual(self.monitor.view()["status"], "current")
        for change in (dict(visibilities=frozenset({"private"})), dict(permission="revoked"),
                       dict(expires=0), dict(permission="read")):
            self.host.return_value = (replace(self.access, **change),)
            self.monitor.refresh()
            self.assertEqual(self.monitor.view()["attention"], 1)
        self.host.side_effect = TimeoutError("internal details")
        self.monitor.refresh()
        self.assertEqual(self.monitor.view()["status"], "unavailable")
        self.assertNotIn("internal details", str(self.monitor.view()))
        self.host.side_effect = None
        self.host.return_value = (self.access,)
        self.monitor.refresh()
        self.assertEqual(self.monitor.view()["status"], "current")
        self.host.return_value = ()
        release = Release("sample", "one", "video", "demo", "general", "public", "", "now",
                          b"sample", "threads")
        self.assertIsNone(self.registry.grant(release, "creator"))

    def test_stop_and_changed_selection_discard_inflight_result(self):
        self.start()
        def stop():
            self.monitor.stop()
            return (self.access,)
        self.host.side_effect = stop
        self.monitor.refresh()
        self.assertIsNone(self.monitor.view()["checked_at"])
        self.host.side_effect = None
        self.start()
        self.registry.select(*self.key, enabled=False)
        self.registry.select(*self.key, enabled=True)
        self.host.reset_mock()
        self.monitor.refresh()
        self.assertFalse(self.monitor.view()["enabled"])
        self.host.assert_not_called()

    def test_studio_worker_checks_without_a_browser(self):
        self.start()
        self.host.return_value = ()
        stopped = Mock()
        stopped.wait.side_effect = [False, True]
        stopped.is_set.return_value = False
        studio = Mock(connections=self.registry, youtube=None, workspace_root=self.root)
        with patch("apps.autopilot.live_monitor.tick") as tick:
            studio_loop(studio, stopped)
            tick.assert_called_once_with(self.root)
        self.assertEqual(self.monitor.view()["status"], "review")
        self.assertEqual(self.host.call_count, 2)
