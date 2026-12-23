"""Session observations use synthetic host responses in temporary workspaces."""
from dataclasses import replace
from pathlib import Path
import json
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap.creator_connections import Access, CreatorConnections, ROUTES
from bootstrap.release_decision import Release


class ConnectionHealthTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.host = Mock(return_value=())
        self.registry = CreatorConnections(self.root, self.host)
        self.now = int(time.time())
        self.access = Access("facebook", "demo", "sample-project", "sample-actor", "sample-revision",
                             self.now + 3600, "publish", frozenset({"general", "adult"}),
                             frozenset({"public", "private"}))
        self.draft = Release("sample-project", "one", "video", "demo", "general", "public", "", "now",
                             b"sample", "facebook")

    def health(self):
        return self.registry.snapshot(health_only=True)["accounts"][0]["health"]

    def test_new_video_destinations_require_fresh_matching_host_grants(self):
        self.assertEqual(ROUTES["instagram"], "reference")
        for provider in ("facebook", "linkedin", "threads", "pinterest"):
            with self.subTest(provider=provider):
                access = replace(self.access, provider=provider)
                draft = replace(self.draft, destination=provider)
                self.host.return_value = (access,)
                self.assertIsNone(self.registry.grant(draft, access.actor))
                self.registry.select(provider, "demo", enabled=True)
                self.assertIsNotNone(self.registry.grant(draft, access.actor))
                self.assertIsNone(self.registry.grant(draft, "different-actor"))
                self.assertIsNone(self.registry.grant(replace(draft, route="website"), access.actor))
                for change in (dict(permission="revoked"), dict(permission="read"), dict(expires=self.now),
                               dict(project="other"), dict(audiences=frozenset({"adult"})),
                               dict(visibilities=frozenset({"private"}))):
                    self.host.return_value = (replace(access, **change),)
                    self.assertIsNone(self.registry.grant(draft, access.actor))
                self.host.return_value = ()
                self.assertIsNone(self.registry.grant(draft, access.actor))
                self.assertIsNone(CreatorConnections(self.root).grant(draft, access.actor))

    def test_saved_only_health_does_not_discover_other_accounts(self):
        self.assertEqual(self.registry.snapshot(health_only=True)["accounts"], [])
        self.host.assert_not_called()
        self.registry.select("facebook", "demo", enabled=True)
        self.assertEqual(self.health(), "missing")
        self.host.return_value = (self.access, replace(self.access, account="other-channel"),
                                  replace(self.access, account="prior", permission="revoked"))
        state = self.registry.snapshot(health_only=True)
        self.assertEqual(len(state["accounts"]), 1)
        self.assertEqual(state["accounts"][0]["health"], "reported")
        self.assertNotIn("providers", state)
        for detail in ("other-channel", "prior", self.access.actor, self.access.project, self.access.revision):
            self.assertNotIn(detail, json.dumps(state) + self.registry.path.read_text())
        self.assertNotIn("prior", str(self.registry.snapshot()))

    def test_health_tracks_changes_without_reusing_grants(self):
        self.registry.select("facebook", "demo", enabled=True)
        for expected, change in (("reported", {}), ("expiring", dict(expires=self.now + 240)),
                                 ("expired", dict(expires=self.now)), ("revoked", dict(permission="revoked")),
                                 ("reduced", dict(permission="read")), ("identity_changed", dict(actor="other")),
                                 ("narrowed", dict(audiences=frozenset({"adult"}))),
                                 ("narrowed", dict(visibilities=frozenset({"private"}))), ("reported", {})):
            self.host.return_value = (replace(self.access, **change),)
            self.assertEqual(self.health(), expected)
            self.assertEqual(self.health(), expected)
        self.host.return_value = ()
        self.assertEqual(self.health(), "lost")
        self.host.side_effect = TimeoutError("private details")
        self.assertEqual(self.health(), "unavailable")
        self.assertNotIn("private details", str(self.registry.snapshot()))
        self.host.side_effect = None
        self.host.return_value = (replace(self.access, permission="read"),)
        self.assertEqual(self.health(), "reduced")
        self.registry.select("facebook", "demo", enabled=False)
        self.registry.select("facebook", "demo", enabled=True)
        self.assertEqual(self.health(), "read_only")

    def test_duplicate_revocation_is_ambiguous_in_both_orders(self):
        self.registry.select("facebook", "demo", enabled=True)
        pair = self.access, replace(self.access, permission="revoked")
        for rows in (pair, pair[::-1]):
            self.host.return_value = rows
            self.assertEqual(self.health(), "unavailable")
            with self.assertRaises(ValueError):
                self.registry.grant(self.draft, self.access.actor)

    def test_revocation_between_preparation_and_dispatch_holds_delivery(self):
        from tests.test_connected_release import ConnectedTests
        for provider in ("facebook", "linkedin", "threads", "pinterest"):
            with self.subTest(provider=provider):
                case = ConnectedTests()
                self.addCleanup(case.doCleanups)
                case.setUp()
                case.channel = (provider, "demo")
                case.access = replace(case.access, provider=provider)
                case.host.return_value = (case.access,)
                case.draft = replace(case.draft, destination=provider)
                case.post("add")
                case.post("record", digest=case.asset.digest, reference="", attribution="", status="ownership_declared")
                initial = case.connected.prepare(case.source)
                self.assertEqual(initial.decision.status, "eligible")
                case.host.return_value = (replace(case.access, permission="revoked"),)
                self.assertEqual(case.connected.dispatch(initial, case.source, case.sender).status, "held")
                case.sender.assert_not_called()
