"""Local Studio requests and synthetic provider responses only."""
from dataclasses import replace
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.command_center.server import CommandCenterStudio
from bootstrap.connector_sources import ConnectorSources
from bootstrap.creator_connections import Access
from bootstrap.release_decision import Release
from bootstrap.youtube_monitor import ChannelResponse


class ConnectorCheckTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.access = Access("threads", "fixture-channel", "sample", "creator", "version",
                             int(time.time()) + 600, "publish", frozenset({"general"}), frozenset({"public"}))
        self.host = Mock(return_value=(self.access,), local_only=True, monitor_host_id="source-fixture",
                         monitor_project="sample", monitor_actor="creator")
        self.studio = CommandCenterStudio(root, account_source=self.host)
        self.registry = self.studio.connections
        self.headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                        "X-CompliAhead-CSRF": self.studio.csrf_token}
        self.enterContext(patch.dict("os.environ", {"COMPLIAHEAD_YOUTUBE_CLIENT_SECRET": ""}))
        self.transport = self.enterContext(patch("http.client.HTTPSConnection", side_effect=AssertionError))
        self.addCleanup(self.transport.assert_not_called)

    def request(self, target="local", *, expected=200, changes=None, headers=None):
        data = dict(action="connector_check", target=target, authorized=True) | (changes or {})
        code, response_headers, raw = self.studio.dispatch_request(
            "POST", "/api/connections", self.headers | (headers or {}), json.dumps(data).encode())
        self.assertEqual(code, expected)
        if code == 200:
            self.assertEqual(response_headers["Cache-Control"], "no-store")
            result = json.loads(raw)
            self.assertLessEqual(set(result), {"source", "status", "count", "selected", "matched", "expired",
                                               "revoked", "checked_at"})
            self.assertIs(type(result["checked_at"]), int)
        for private in (b"fixture-channel", b"source-fixture", b"provider details", b"version", b"creator"):
            self.assertNotIn(private, raw)
        return json.loads(raw)

    def youtube(self, *, monitor=True):
        from tests.test_youtube_monitor import YouTubeMonitorTests
        case = YouTubeMonitorTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.sign_in(monitor=monitor)
        self.studio.youtube = case.auth
        case.api.reset_mock()
        return case

    def test_explicit_request_only(self):
        for auth in (None, False, 1, "true"):
            self.request(changes={"authorized": auth}, expected=400)
        self.request(headers={"X-CompliAhead-CSRF": ""}, expected=403)
        self.request(changes={"source": "youtube_api"}, expected=400)
        self.request(changes={"account": "fixture-channel"}, expected=400)
        self.request("other", expected=400)
        self.host.assert_not_called()
        self.assertFalse(self.registry.path.exists())

    def test_local_refresh_is_fresh_aggregate_only(self):
        self.registry.select("threads", self.access.account, enabled=True)
        self.registry.select("threads", "unavailable", enabled=True)
        initial = self.registry.selections()
        first = self.request()
        self.assertEqual(first["source"], "local_report")
        self.assertEqual((first["matched"], first["selected"]), (1, 2))
        self.host.return_value = (replace(self.access, expires=0),
                                  replace(self.access, account="unavailable", permission="revoked"))
        result = self.request()
        self.assertEqual((result["count"], result["expired"], result["revoked"]), (0, 1, 1))
        self.assertEqual(self.host.call_count, 2)
        self.assertEqual(initial, self.registry.selections())
        self.assertFalse(self.registry.background.view()["enabled"])

    def test_missing_context_stops_before_reading_and_empty_invalid_reports_are_refused(self):
        self.host.monitor_actor = None
        self.assertEqual(self.request()["source"], "unavailable")
        self.host.assert_not_called()
        self.host.monitor_actor = "creator"
        for rows in ("", b"", {}):
            self.host.return_value = rows
            self.assertEqual(self.request()["source"], "unavailable")
        self.host.return_value = ()
        self.assertEqual(self.request()["status"], "empty")

    def test_local_result_discarded_if_selection_or_context_changes(self):
        def changed_selection():
            self.registry.select("threads", self.access.account, enabled=True)
            return (self.access,)
        def changed_actor():
            self.host.monitor_actor = "different"
            return (self.access,)
        for change in (changed_selection, changed_actor):
            self.host.side_effect = change
            self.assertEqual(self.request()["source"], "unavailable")

    def test_unsupported_conflicting_or_failed_local_host_is_unavailable(self):
        self.host.local_only = False
        self.assertEqual(self.request()["source"], "unavailable")
        self.host.assert_not_called()
        self.host.local_only = True
        for rows in ((self.access, self.access), (replace(self.access, project="wrong"),)):
            self.host.return_value = rows
            self.assertEqual(self.request()["source"], "unavailable")
        self.host.side_effect = TimeoutError("provider details")
        self.assertEqual(self.request()["source"], "unavailable")

    def test_simulated_source_or_mixed_group_cannot_supply_a_publish_grant(self):
        self.registry.select("threads", self.access.account, enabled=True)
        draft = Release("sample", "one", "video", self.access.account, "general", "public", "", "now",
                        b"example", "threads")
        self.assertIsNotNone(self.registry.grant(draft, "creator"))
        self.host.simulated = True
        self.assertEqual(self.request()["source"], "simulated")
        self.assertIsNone(self.registry.grant(draft, "creator"))
        self.host.simulated = False
        other = Mock(return_value=(), local_only=True, simulated=True, monitor_host_id="second",
                     monitor_project="sample", monitor_actor="creator")
        self.registry.source = ConnectorSources(self.host, other, project="sample", actor="creator")
        self.assertTrue(self.registry.snapshot()["simulated"])
        self.assertEqual(self.request()["source"], "simulated")
        self.assertIsNone(self.registry.grant(draft, "creator"))

    def test_youtube_unconfigured_or_one_time_discovery_does_not_refresh(self):
        self.assertEqual(self.request("youtube")["status"], "unconfigured")
        case = self.youtube(monitor=False)
        self.assertEqual(self.request("youtube")["status"], "off")
        case.api.assert_not_called()
        self.host.assert_not_called()

    def test_youtube_cooldown_simulation_and_expiry(self):
        case = self.youtube()
        self.assertEqual(self.request("youtube")["status"], "cooldown")
        case.api.assert_not_called()
        case.api.return_value = {"items": [{"id": "fixture-channel"}]}
        case.advance(30)
        report = self.request("youtube")
        self.assertEqual((report["source"], report["count"]), ("simulated", 1))
        host, path = case.api.call_args.args
        self.assertEqual(host, "youtube.googleapis.com")
        self.assertEqual(parse_qs(urlsplit(path).query),
                         dict(part=["id"], mine=["true"], maxResults=["50"], fields=["items(id),nextPageToken"]))
        self.assertEqual(self.request("youtube")["source"], "unavailable")
        case.advance(3600)
        self.assertEqual(self.request("youtube")["status"], "expired")
        self.assertEqual(case.api.call_count, 1)

    def test_channel_response_contract_and_explicit_simulation(self):
        case = self.youtube()
        self.registry.select("youtube_studio", "fixture-channel", enabled=True)
        self.registry.select("youtube_studio", "another", enabled=True)
        case.api.return_value = ChannelResponse(items=[{"id": "fixture-channel"}])
        case.advance(30)
        report = self.request("youtube")
        self.assertEqual((report["source"], report["status"]), ("youtube_api", "missing"))
        self.assertEqual((report["selected"], report["matched"]), (2, 1))
        case.auth.simulated = True
        case.advance(30)
        self.assertEqual(self.request("youtube")["source"], "simulated")
        case.advance(30)
        case.api.side_effect = TimeoutError("provider details")
        self.assertEqual(self.request("youtube")["source"], "unavailable")
        self.host.assert_not_called()

    def test_clearing_session_during_request_discards_response(self):
        case = self.youtube()
        case.advance(30)
        def delayed(*args, **kwargs):
            case.auth.clear()
            return ChannelResponse(items=[{"id": "fixture-channel"}])
        case.api.side_effect = delayed
        self.assertEqual(self.request("youtube")["source"], "unavailable")
