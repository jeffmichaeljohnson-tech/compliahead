"""Check the local host adapter against real temporary Studio and project state."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import json
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.command_center.server import CommandCenterStudio
from apps.autopilot.os_service import persist_autopilot_state
from bootstrap.connected_release import ConnectedRelease, SourceAsset
from bootstrap.creator_connections import Access
from bootstrap.project_installer import bootstrap_project
from bootstrap.release_assets import Asset, EvidenceStatus, RightsEvidence
from bootstrap.release_decision import Release, Review, Rule


class ConnectedTests(unittest.TestCase):
    initial_assets = ()

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.root = root
        for asset in self.initial_assets:
            (root / asset.name).write_bytes(asset.data)
        if self._testMethodName == "test_website_hold_at_handoff_does_not_hold_video":
            for name in ("privacy.md", "terms.md"):
                (root / name).write_text("Example project document for " + name)
        bootstrap_project(root, answers_override={
            "project_mode": "GREENFIELD", "actor_role": "deployer", "compliance_tier": "shield",
            "regulatory_tracks": ["iso_42001_42005_42006"], "regional_industry_packs": ["general_software"],
            "publishing_surfaces": ["git_push"], "commercial_publishing": True,
            "core_values_mode": "statutory_floor_only", "covenant_confirmation": "I ACCEPT",
        })
        persist_autopilot_state(root, {"installed": False, "watch_scope": "all_files"})
        self.expires = int(time.time()) + 600
        self.channel = ("youtube_studio", "demo")
        self.access = Access(*self.channel, "sample", "creator", "revision", self.expires, "publish",
                             frozenset({"general"}), frozenset({"public"}))
        self.host = Mock(return_value=(self.access,))
        self.studio = CommandCenterStudio(root, account_source=self.host)
        self.connected = ConnectedRelease(self.studio.connections, self.policy)
        self.asset = Asset("clip.au", b"fixture")
        self.draft = Release("sample", "one", "video", "demo", "general", "public", "", "now",
                             self.asset.data, self.channel[0])
        self.sender = Mock(return_value=True)
        self.post("add")
        self.post("record", digest=self.asset.digest, reference="", attribution="", status="ownership_declared")

    def post(self, action, **fields):
        headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                   "X-CompliAhead-CSRF": self.studio.csrf_token}
        if action != "withdraw":
            fields.update(provider=self.channel[0], account=self.channel[1])
        body = json.dumps(dict(action=action, **fields)).encode()
        code, _, raw = self.studio.dispatch_request("POST", "/api/connections", headers, body)
        self.assertEqual(code, 200, raw[:150])
        return json.loads(raw)

    def source(self):
        return self.draft, SourceAsset(self.asset), ()

    def policy(self, action):
        return Review("creator", "solo_owner", "policy", action.fingerprint(), self.expires,
                      (Rule("service", "platform", True),))

    def test_browser_changes_and_host_revocation_stop_dispatch(self):
        before = self.connected.prepare(self.source)
        self.assertEqual(before.decision.status, "eligible")
        def held():
            self.assertEqual(self.connected.dispatch(before, self.source, self.sender).status, "held")
        for state in ((), (replace(self.access, permission="read"),), (replace(self.access, revision="changed"),)):
            self.host.return_value = state
            held()
        self.host.side_effect = TimeoutError
        held()
        self.host.side_effect = None
        self.host.return_value = (self.access,)
        self.post("disconnect")
        held()
        row = self.post("add")["evidence"][0]
        held()
        before = self.connected.prepare(self.source)
        self.post("withdraw", id=row["id"])
        held()
        self.sender.assert_not_called()

    def test_confirmed_alternate_credit_is_rechecked(self):
        alternate = Asset("other.au", b"safe sample")
        conflict = RightsEvidence(EvidenceStatus.CONFLICT, "fixture", asset_sha256=self.asset.digest)
        other = RightsEvidence(EvidenceStatus.LICENSED, "confirmed", frozenset({"video"}), "Exact credit",
                               requires_attribution=True, account="demo", asset_sha256=alternate.digest,
                               destination=self.channel[0])
        self.connected.library.record(conflict)
        self.connected.library.record(other)
        def source():
            return self.draft, SourceAsset(self.asset), (SourceAsset(alternate),)
        expected = self.connected.prepare(source)
        self.assertTrue(expected.substituted)
        self.assertEqual(expected.release.description, "Exact credit")
        self.assertEqual(self.draft.description, "")
        self.assertIn(b"Exact credit", expected.release.content)
        self.assertEqual(expected.decision.digest, sha256(expected.release.envelope()).hexdigest())
        self.connected.library.withdraw(other)
        self.assertEqual(self.connected.dispatch(expected, source, self.sender).status, "held")
        self.sender.assert_not_called()
        self.connected.library.record(other)
        for status in ("accepted", "held"):
            self.assertEqual(self.connected.dispatch(expected, source, self.sender).status, status)
        self.sender.assert_called_once_with(expected.release.envelope())

    def test_profile_change_and_missing_host_evidence_hold_only_the_affected_release(self):
        from bootstrap.jurisdiction_rules import DEFAULT_FACTS
        from bootstrap.policy_review import update
        before = self.connected.prepare(self.source)
        state = update(self.root, dict(action="save", facts=dict(DEFAULT_FACTS, endorsement=True),
                                       states=["CO"], revision=None))
        self.assertIsNone(state["review_id"])
        self.assertIn("CHECK_ENDORSEMENT_PLACEMENT", self.connected.prepare(self.source).decision.reasons)
        self.connected.policy = lambda action: replace(self.policy(action), rules=(
            Rule("ENDORSEMENT_PLACEMENT", "personal", True),))
        self.assertEqual(self.connected.prepare(self.source).decision.status, "held")
        self.connected.policy = lambda action: replace(self.policy(action), rules=(
            Rule("ENDORSEMENT_PLACEMENT", "required", True),))
        self.assertEqual(self.connected.dispatch(before, self.source, self.sender).status, "held")
        self.sender.assert_not_called()
        checked = self.connected.prepare(self.source)
        self.assertEqual(self.connected.dispatch(checked, self.source, self.sender).status, "accepted")

    def test_document_added_during_last_source_refresh_holds_delivery(self):
        from bootstrap.jurisdiction_rules import DEFAULT_FACTS
        from bootstrap.policy_review import update
        notice = self.root / "privacy.md"
        state = update(self.root, dict(action="save", facts=DEFAULT_FACTS, states=[], revision=None))
        self.assertEqual(state["status"], "OBSERVED")
        expected = self.connected.prepare(self.source)
        self.assertEqual(expected.decision.status, "eligible")
        calls = 0

        def source():
            nonlocal calls
            calls += 1
            if calls == 2:
                notice.write_text("Updated project notice.")
            return self.source()

        outcome = self.connected.dispatch(expected, source, self.sender)
        self.assertEqual(calls, 2)
        self.assertEqual(outcome.status, "held")
        self.sender.assert_not_called()

    def test_permission_removed_during_project_scan_prevents_reservation(self):
        before = self.connected.prepare(self.source)
        self.host.side_effect = [(self.access,), ()]
        self.assertEqual(self.connected.dispatch(before, self.source, self.sender).status, "held")
        self.sender.assert_not_called()
        self.host.side_effect = None
        self.assertEqual(self.connected.dispatch(before, self.source, self.sender).status, "accepted")

    def test_changed_selection_or_rule_at_final_read_prevents_reservation(self):
        expected = self.connected.prepare(self.source)
        revised = replace(self.asset, data=b"new edit")
        changed = replace(self.draft, content=revised.data), SourceAsset(revised), ()
        for source in (changed, (self.draft, SourceAsset(replace(self.asset, name="other.au")), ())):
            read = Mock(side_effect=[self.source(), source])
            self.assertEqual(self.connected.dispatch(expected, read, self.sender).status, "held")
            self.assertEqual(read.call_count, 2)
        current = self.policy(expected.release)
        self.connected.policy = Mock(side_effect=[
            current, replace(current, rules=(Rule("service", "platform", False),))])
        self.assertEqual(self.connected.dispatch(expected, self.source, self.sender).status, "held")
        self.sender.assert_not_called()
        self.connected.policy = self.policy
        self.assertEqual(self.connected.dispatch(expected, self.source, self.sender).status, "accepted")

    def test_edited_preview_cannot_authorize_original(self):
        expected = self.connected.prepare(self.source)
        for edit in (dict(description="Edited"), dict(content=expected.release.content + b"x")):
            changed = replace(expected, release=replace(expected.release, **edit))
            self.assertEqual(self.connected.dispatch(changed, self.source, self.sender).status, "held")
        self.sender.assert_not_called()

    def test_scope_change_does_not_reload_source(self):
        before = self.connected.prepare(self.source)
        persist_autopilot_state(self.root, {"watch_scope": "workspace_only", "onboarding_profile": {"selected_folders": []}})
        read = Mock()
        self.assertEqual(self.connected.dispatch(before, read, self.sender).status, "held")
        read.assert_not_called()
        self.sender.assert_not_called()

    def test_website_hold_at_handoff_does_not_hold_video(self):
        from unittest.mock import patch
        from apps.autopilot import live_monitor
        from bootstrap.jurisdiction_rules import DEFAULT_FACTS
        from bootstrap.policy_review import update
        profile = update(self.root, dict(action="save", facts=DEFAULT_FACTS, states=[], revision=None))
        update(self.root, dict(action="acknowledge", review_id=profile["review_id"]))
        video = self.draft
        self.channel = ("website", "https://creator.example")
        self.post("add")
        self.post("record", digest=self.asset.digest, reference="", attribution="", status="ownership_declared")
        self.host.return_value = (self.access, replace(self.access, provider="website", account=self.channel[1]))
        self.draft = replace(video, destination="website", route="website", account=self.channel[1])
        def monitor(action, **fields):
            state = live_monitor.snapshot(self.root)
            return live_monitor.update(self.root, dict(action=action, revision=state["revision"], **fields))
        site = monitor("site_enable", origin=self.channel[1], authorized=True)["site"]
        self.assertEqual(self.connected.prepare(self.source).decision.status, "held")
        with patch("bootstrap.website_monitor.fetch_manifest", return_value=site["template"]):
            monitor("site_check")
        prepared = self.connected.prepare(self.source)
        self.assertEqual(prepared.decision.status, "eligible")
        calls = 0
        def source():
            nonlocal calls
            calls += 1
            if calls == 2:
                monitor("site_stop")
            return self.source()
        self.assertEqual(self.connected.dispatch(prepared, source, self.sender).status, "held")
        self.assertEqual(calls, 2)
        self.sender.assert_not_called()
        self.draft = video
        self.assertEqual(self.connected.prepare(self.source).decision.status, "eligible")
