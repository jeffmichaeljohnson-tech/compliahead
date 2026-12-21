"""Exercise synthetic local readers through the Studio factory and real request handlers."""
from dataclasses import replace
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.command_center.server import create_command_center_http_server
from bootstrap.connector_sources import ConnectorSources
from bootstrap.creator_connections import Access, CreatorConnections
from bootstrap.release_decision import Release


def reader(identifier, *entries):
    return Mock(local_only=True, monitor_host_id=identifier, monitor_project="sample",
                monitor_actor="creator", return_value=entries)


def combine(*sources):
    return ConnectorSources(*sources, project="sample", actor="creator")


class ConnectorTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.video = Access("threads", "channel", "sample", "creator", "host-revision",
                            int(time.time()) + 3600, "publish", frozenset({"general"}), frozenset({"public"}))
        self.site = Access("website", "https://sample.example", "sample", "creator", "version", self.video.expires)
        self.social = reader("social-fixture", self.video)
        self.web = reader("web-fixture", self.site)
        self.sources = combine(self.social, self.web)
        self.connections = CreatorConnections(self.root, self.sources)
        self.draft = Release("sample", "one", "video", "channel", "general", "public", "", "now",
                             b"example", "threads")

    def studio(self, sources):
        with patch("socket.socket") as socket:
            server, studio = create_command_center_http_server(
                workspace_root=self.root, account_source=sources, bind_and_activate=False)
            self.addCleanup(server.server_close)
            socket.return_value.bind.assert_not_called()
            socket.return_value.connect.assert_not_called()
        return studio

    def request(self, studio, data=None, *, expected=200, health=False):
        headers = {"Host": "localhost:8432", "Origin": "http://localhost:8432",
                   "X-CompliAhead-CSRF": studio.csrf_token}
        route = "/api/connections" + ("?view=health" if health else "")
        code, _, raw = studio.dispatch_request("POST" if data else "GET", route, headers,
                                               json.dumps(data).encode() if data else b"")
        self.assertEqual(code, expected, raw[:100])
        return json.loads(raw)

    def test_factory_discovery_selection_and_background_recheck(self):
        studio = self.studio(self.sources)
        self.social.assert_not_called()
        self.web.assert_not_called()
        self.assertEqual(self.request(studio, health=True)["accounts"], [])
        self.social.assert_not_called()
        self.web.assert_not_called()
        view = self.request(studio)
        self.assertEqual(view["connector_count"], 2)
        self.assertEqual({row["provider"] for row in view["accounts"]}, {"threads", "website"})
        self.assertFalse(studio.connections.selections())
        self.assertFalse(view["background"]["enabled"])
        self.assertIsNone(studio.connections.grant(self.draft, "creator"))
        for private in ("web-fixture", "social-fixture", "host-revision", self.sources.monitor_host_id):
            self.assertNotIn(private, json.dumps(view))
        choice = next(row["choice"] for row in view["accounts"] if row["provider"] == "threads")
        added = self.request(studio, dict(action="add_choice", choice=choice))
        self.assertEqual(list(studio.connections.selections()), [("threads", "channel")])
        self.assertIsNotNone(studio.connections.grant(self.draft, "creator"))
        self.assertFalse(added["background"]["enabled"])
        enabled = self.request(studio, dict(action="background_start", authorized=True, remember=True,
                                            revision=added["background"]["revision"]))
        self.assertTrue(enabled["background"]["remembered"])
        self.social.return_value = (replace(self.video, permission="revoked"),)
        studio.connections.background.refresh()
        state = self.request(studio, health=True)
        self.assertEqual(state["background"]["attention"], 1)
        self.assertEqual(len(state["accounts"]), 1)
        self.assertEqual(state["accounts"][0]["health"], "revoked")
        self.assertIsNone(studio.connections.grant(self.draft, "creator"))
        self.request(studio, {"action": "background_stop"})
        self.assertFalse(studio.connections.background.view()["enabled"])

    def test_only_explicit_matching_local_readers_are_registered(self):
        for attr, bad in (("local_only", 1), ("monitor_project", "other"), ("monitor_actor", "other"),
                          ("monitor_host_id", ""), ("monitor_host_id", "social-fixture")):
            other = reader("other")
            setattr(other, attr, bad)
            with self.assertRaises(ValueError):
                combine(self.social, other)
            other.assert_not_called()
        for entries in ((), (self.sources,), (None,), (lambda: (),), (self.web, self.web)):
            with self.assertRaises(ValueError):
                combine(*entries)
        self.web.assert_not_called()
        self.social.assert_not_called()

    def test_duplicate_stale_or_revoked_account_never_overrides_another_source(self):
        self.connections.select("threads", "channel", enabled=True)
        for stale in (self.video, replace(self.video, expires=0), replace(self.video, permission="revoked")):
            self.web.return_value = (stale,)
            for group in (self.sources, combine(self.web, self.social)):
                self.connections.source = group
                self.assertEqual(self.connections.snapshot()["discovery"], "unavailable")
                with self.assertRaises(ValueError):
                    self.connections.grant(self.draft, "creator")

    def test_unavailable_or_incomplete_reports_return_no_partial_choices(self):
        studio = self.studio(self.sources)
        choices = self.request(studio)["accounts"]
        self.web.side_effect = TimeoutError("internal details")
        state = self.request(studio)
        self.assertEqual(state["discovery"], "unavailable")
        self.assertNotIn("internal details", str(state))
        self.assertFalse(state["accounts"])
        self.request(studio, dict(action="add_choice", choice=choices[0]["choice"]), expected=400)
        self.assertFalse(studio.connections.selections())
        self.web.side_effect = None
        for rows in (None, {}, "invalid", (self.site, None), (replace(self.site, project="other"),),
                     (replace(self.site, actor="other"),)):
            self.web.return_value = rows
            self.assertEqual(self.request(studio)["discovery"], "unavailable")

    def test_expired_or_read_only_rows_cannot_grant(self):
        self.connections.select("threads", "channel", enabled=True)
        for change in (dict(expires=0), dict(permission="read"), dict(permission="revoked")):
            self.social.return_value = (replace(self.video, **change),)
            self.assertIsNone(self.connections.grant(self.draft, "creator"))
            self.assertEqual(self.connections.snapshot()["discovery"], "available")
        self.assertNotIn("channel", str(CreatorConnections(
            self.root / "unselected", self.sources).snapshot()["accounts"]))

    def test_identity_change_before_or_during_read_discards_the_result(self):
        self.web.local_only = False
        self.assertEqual(self.connections.snapshot()["discovery"], "unavailable")
        self.social.assert_not_called()
        self.web.assert_not_called()
        self.web.local_only = True

        def changed():
            self.social.monitor_actor = "other"
            return (self.site,)

        self.web.side_effect = changed
        self.assertEqual(self.connections.snapshot()["discovery"], "unavailable")
        self.assertFalse(self.sources.local_only)

    def test_membership_is_stable_across_reordering_but_expansion_requires_consent(self):
        self.connections.select("threads", "channel", enabled=True)
        monitor = self.connections.background
        monitor.start(authorized=True, revision=monitor.view()["revision"], remember=True)
        restarted = self.studio(combine(self.web, self.social))
        restarted.connections.background.refresh()
        self.assertTrue(restarted.connections.background.view()["remembered"])
        other = reader("new-fixture")
        expanded = self.studio(combine(self.web, self.social, other))
        expanded.connections.background.refresh()
        self.assertTrue(expanded.connections.background.view()["paused"])
        other.assert_not_called()
        self.request(expanded, dict(action="background_stop"))
        self.assertFalse(monitor.view()["enabled"])

    def test_registry_source_changes_during_a_read_discard_the_previous_result(self):
        self.connections.select("threads", "channel", enabled=True)

        def detached():
            self.connections.source = None
            return (self.site,)

        self.web.side_effect = detached
        with self.assertRaises(ValueError):
            self.connections.grant(self.draft, "creator")
        self.connections.source = self.sources
        state = self.connections.snapshot()
        self.assertEqual(state["discovery"], "unavailable")
        self.assertEqual(state["accounts"][0]["status"], "saved")

    def test_late_failure_and_limit_apply_to_the_complete_result(self):
        def interrupted():
            yield self.site
            raise TimeoutError("private provider details")

        self.web.return_value = interrupted()
        self.assertEqual(self.connections.snapshot()["accounts"], [])
        self.web.return_value = (replace(self.video, account=f"another-{i}") for i in range(512))
        self.assertEqual(self.connections.snapshot()["discovery"], "unavailable")

    def test_dispatch_rechecks_the_reader_of_origin_even_when_revision_is_repeated(self):
        from tests.test_connected_release import ConnectedTests
        case = ConnectedTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.social.return_value = (case.access,)
        case.studio.connections.source = self.sources
        plan = case.connected.prepare(case.source)
        self.assertEqual(plan.decision.status, "eligible")
        self.web.side_effect = TimeoutError
        self.assertEqual(case.connected.dispatch(plan, case.source, case.sender).status, "held")
        self.web.side_effect = None
        self.social.return_value = ()
        self.web.return_value = (case.access,)
        self.assertEqual(case.connected.dispatch(plan, case.source, case.sender).status, "held")
        case.sender.assert_not_called()
