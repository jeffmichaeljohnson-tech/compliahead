"""Synthetic host account choices, tested through the local Studio handler."""
from dataclasses import replace
from pathlib import Path
import json
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.command_center.server import CommandCenterStudio
from bootstrap.creator_connections import Access


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.entry = Access("pinterest", "available", "project-sample", "actor-sample", "v1", int(time.time()) + 900)
        self.host = Mock(return_value=(self.entry,))
        self.studio = CommandCenterStudio(root, account_source=self.host)

    def request(self, body=None, expected=200):
        headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                   "X-CompliAhead-CSRF": self.studio.csrf_token}
        code, _, raw = self.studio.dispatch_request("POST" if body else "GET", "/api/connections",
                                                   headers, json.dumps(body).encode() if body else b"")
        self.assertEqual(code, expected)
        return json.loads(raw)

    def test_select_one_current_host_choice_and_keep_read_only(self):
        self.host.return_value = (self.entry, replace(self.entry, account="unavailable", permission="revoked"),
                                  replace(self.entry, account="old", expires=0))
        rows = self.request()["accounts"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["access"], "read")
        self.assertNotIn(self.entry.actor, str(rows))
        self.assertFalse(self.studio.connections.selections())
        action = dict(action="add_choice", choice=rows[0]["choice"])
        self.request(action | {"permission": "publish"}, 400)
        result = self.request(action)["accounts"][0]
        self.assertNotIn("choice", result)
        self.assertEqual(result["status"], "read_only")

    def test_stale_or_ambiguous_choice_saves_nothing(self):
        action = dict(action="add_choice", choice=self.request()["accounts"][0]["choice"])
        for entries in ((), (self.entry, self.entry), (replace(self.entry, actor="different"),),
                        (replace(self.entry, revision="changed"),), (replace(self.entry, permission="revoked"),)):
            self.host.return_value = entries
            self.request(action, 400)
            self.assertFalse(self.studio.connections.selections())
        self.host.side_effect = TimeoutError("internal message")
        self.assertNotIn("internal message", str(self.request(action, 400)))

    def test_user_can_remember_and_forget_a_chosen_account(self):
        self.host.local_only = True
        self.host.monitor_host_id = "synthetic-host"
        self.host.monitor_project = self.entry.project
        self.host.monitor_actor = self.entry.actor
        choice = self.request()["accounts"][0]["choice"]
        state = self.request(dict(action="add_choice", choice=choice))["background"]
        self.assertTrue(state["can_remember"])
        action = dict(action="background_start", revision=state["revision"], authorized=True, remember=True)
        self.host.return_value = ()
        self.assertIn("clear Remember", self.request(action, 400)["error"])
        self.host.return_value = (self.entry,)
        self.assertTrue(self.request(action)["background"]["remembered"])
        self.assertFalse(self.request(dict(action="background_stop"))["background"]["remembered"])
