"""Restart behavior in isolated synthetic workspaces, with no real host."""
from dataclasses import replace
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap.creator_connections import Access, CreatorConnections


class PreferenceTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.entry = Access("threads", "demo", "project-sample", "creator-sample", "v1", int(time.time()) + 900)
        self.host = Mock(return_value=(self.entry,), local_only=True, monitor_host_id="host-sample",
                         monitor_actor=self.entry.actor, monitor_project=self.entry.project)
        self.registry = CreatorConnections(self.root, self.host)
        self.registry.select("threads", "demo", enabled=True)
        self.monitor = self.registry.background
        self.path = self.monitor.preferences.path

    def start(self, remember=True):
        self.monitor.start(authorized=True, revision=self.monitor.view()["revision"], remember=remember)

    def restart(self):
        return CreatorConnections(self.root, self.host).background

    def test_remember_resumes_same_context_and_stop_forgets_across_sessions(self):
        self.start()
        self.assertRegex(self.path.read_text(), "^[0-9a-f]{64}$")
        self.host.reset_mock()
        restored = self.restart()
        restored.refresh()
        self.host.assert_called_once_with()
        self.assertTrue(restored.view()["remembered"])
        self.assertEqual(restored.view()["status"], "current")
        restored.stop()
        self.host.reset_mock()
        self.monitor.refresh()
        self.restart().refresh()
        self.host.assert_not_called()
        self.assertFalse(self.monitor.view()["enabled"])

    def test_studio_shutdown_preserves_explicit_choice_until_stop(self):
        from apps.command_center.http_transport import (
            BoundedThreadingHTTPServer, create_command_center_http_server,
        )
        server, studio = create_command_center_http_server(
            workspace_root=self.root, account_source=self.host, bind_and_activate=False,
        )
        monitor = studio.connections.background
        with server, patch.object(BoundedThreadingHTTPServer, "serve_forever"):
            monitor.start(authorized=True, revision=monitor.view()["revision"], remember=True)
            self.assertTrue(monitor.view()["enabled"])
            server.serve_forever()
        self.assertFalse(monitor.view()["enabled"])
        restored = self.restart()
        restored.refresh()
        self.assertTrue(restored.view()["remembered"])
        self.assertEqual(restored.view()["status"], "current")
        restored.stop()
        self.assertFalse(self.restart().view()["enabled"])

    def test_session_and_invalid_opt_in_do_not_persist(self):
        for flag in ("true", 1, None):
            with self.assertRaises(ValueError):
                self.start(flag)
        self.host.monitor_host_id = ""
        with self.assertRaises(ValueError):
            self.start()
        self.start(False)
        self.assertFalse(self.path.exists())
        self.assertFalse(self.restart().view()["enabled"])

    def test_only_current_matching_host_reports_can_start_a_remembered_session(self):
        for entries in ((), (replace(self.entry, actor="other"),), (replace(self.entry, expires=0),),
                        (replace(self.entry, permission="revoked"),), (replace(self.entry, project="other"),)):
            self.host.return_value = entries
            with self.assertRaises(ValueError):
                self.start()
            self.assertFalse(self.path.exists())
        self.host.side_effect = TimeoutError
        with self.assertRaises(ValueError):
            self.start()
        self.assertFalse(self.path.exists())

    def test_restart_declines_changed_host_actor_project_workspace_and_selection(self):
        self.start()
        self.host.reset_mock()
        for field in ("monitor_host_id", "monitor_project", "monitor_actor", "local_only"):
            old = getattr(self.host, field)
            setattr(self.host, field, "another")
            restored = self.restart()
            restored.refresh()
            self.assertTrue(restored.view()["paused"])
            setattr(self.host, field, old)
        other = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        clone = CreatorConnections(other, self.host)
        clone.path.parent.mkdir(parents=True)
        clone.path.write_bytes(self.registry.path.read_bytes())
        clone.background.preferences.path.write_bytes(self.path.read_bytes())
        clone.background.refresh()
        self.assertFalse(clone.background.view()["enabled"])
        self.registry.select("threads", "demo", enabled=False)
        self.registry.select("threads", "demo", enabled=True)
        restored = self.restart()
        restored.refresh()
        self.assertTrue(restored.view()["paused"])
        self.host.assert_not_called()
        restored.stop()
        self.assertFalse(self.restart().view()["paused"])

    def test_mismatch_and_malformed_preference_do_not_continue_checks(self):
        self.start()
        self.host.return_value = (replace(self.entry, actor="different"),)
        restored = self.restart()
        restored.refresh()
        self.assertFalse(restored.view()["enabled"])
        self.host.reset_mock()
        restored.refresh()
        self.path.write_text("broken")
        with self.assertRaises(ValueError):
            self.restart().refresh()
        self.host.assert_not_called()
