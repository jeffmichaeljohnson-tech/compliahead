"""Temporary creator projects sharing one host-authorized permission."""
from dataclasses import replace
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests import test_connected_release as fixtures
from apps.autopilot.credit_monitor import snapshot
from bootstrap.attribution_library import AttributionLibrary
from bootstrap.creator_connections import CreatorConnections
from bootstrap.permission_reuse import ReuseGrant, effective_index
from bootstrap.release_assets import EvidenceStatus, ReleasePreparationError


class ReuseTests(unittest.TestCase):
    def setUp(self):
        project = self.project = fixtures.ConnectedTests()
        self.addCleanup(project.doCleanups)
        project.setUp()
        host = self.host = project.connected
        origin = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.source = CreatorConnections(origin)
        self.source.select(*project.channel, enabled=True)
        self.library = AttributionLibrary(origin)
        local, = host.library.index().records
        host.library.withdraw(local)
        self.item = replace(local, origin="trusted", status=EvidenceStatus.LICENSED,
                            reference="temporary license", attribution="Exact wording", requires_attribution=True)
        self.library.record(self.item)
        self.grant = ReuseGrant.issue(origin, host.root, project="sample", actor="creator",
                                      evidence=self.item, expires=project.expires-5, revision="v1")
        host.connections.reuse_source = Mock(return_value=(self.grant,))

    def test_scoped_without_permanent_copy(self):
        delivery = self.host.prepare(self.project.source)
        self.assertEqual(delivery.decision.status, "eligible")
        self.assertEqual(delivery.release.description, "Exact wording")
        self.assertLessEqual(delivery.review.valid_until, self.grant.expires)
        reply = snapshot(self.host.root, connections=self.host.connections)
        self.assertEqual(reply["rows"][0]["credits"], ["Exact wording"])
        self.assertNotIn(str(self.source.root), str(reply))
        self.assertFalse(self.host.library.index().records)
        self.assertFalse(snapshot(self.host.root)["rows"])
        self.assertEqual(self.host.dispatch(delivery, self.project.source, self.project.sender).status, "accepted")

    def test_revocation_or_revision_stops_prepared_send(self):
        expected = self.host.prepare(self.project.source)
        for grants in ((), (replace(self.grant, revision="v2"),)):
            self.host.connections.reuse_source.return_value = grants
            self.assertEqual(self.host.dispatch(expected, self.project.source, self.project.sender).status, "held")
        self.host.connections.reuse_source.return_value = (self.grant,)
        self.library.withdraw(self.item)
        self.assertEqual(self.host.dispatch(expected, self.project.source, self.project.sender).status, "held")
        self.project.sender.assert_not_called()

    def test_exact_project_account_and_expiry(self):
        self.assertFalse(effective_index(self.host.connections, actor="another").records)
        for change in (dict(project="other"), dict(actor="other"), dict(target=self.source.root),
                       dict(account="other"), dict(asset_digest="a"*64), dict(evidence_id="b"*64),
                       dict(expires=1), dict(target_selection="old"), dict(source_selection="old")):
            with self.subTest(fields=list(change)):
                self.host.connections.reuse_source.return_value = (replace(self.grant, **change),)
                with self.assertRaises(ReleasePreparationError):
                    self.host.prepare(self.project.source)

    def test_confirmation_cannot_replace_conflict(self):
        for library in (self.library, self.host.library):
            conflict = replace(self.item, status=EvidenceStatus.CONFLICT)
            library.record(conflict)
            with self.assertRaises(ReleasePreparationError):
                self.host.prepare(self.project.source)
            library.withdraw(conflict)
        self.source.select(*self.project.channel, enabled=False)
        self.source.select(*self.project.channel, enabled=True)
        self.assertFalse(effective_index(self.host.connections).records)

    def test_session_error_does_not_reuse_a_previous_preview(self):
        self.assertTrue(snapshot(self.host.root, connections=self.host.connections)["rows"])
        self.host.connections.reuse_source.side_effect = TimeoutError
        with self.assertRaises(PermissionError):
            snapshot(self.host.root, connections=self.host.connections)
