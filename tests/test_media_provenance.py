"""Exercise actual temporary Builder projects and the same host handoff as Studio."""
from dataclasses import replace
from io import BytesIO
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot.os_service import persist_autopilot_state
from apps.command_center.server import CommandCenterStudio
from bootstrap import creator_standards, launch_coordinator
from bootstrap.connected_release import ConnectedRelease, SourceAsset
from bootstrap.creator_connections import Access
from bootstrap.launch_review import choices
from bootstrap.media_provenance import ORIGINAL, Selection
from bootstrap.project_installer import bootstrap_project
from bootstrap.publish_gate import evaluate_project_publish_readiness as gate
from bootstrap.release_assets import Asset, EvidenceStatus, RightsEvidence
from bootstrap.release_decision import Release, Review, Rule
from tests.test_media_metadata import wave, riff


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.asset = Asset("clip.wav", wave())
        self.other = Asset("other.wav", wave(riff(b"ICOP", b"Example recording")))
        for item in (self.asset, self.other):
            (self.root / item.name).write_bytes(item.data)
        bootstrap_project(self.root, answers_override=dict(
            actor_role="creator", compliance_tier="builder", project_mode="GREENFIELD",
            regional_industry_packs=["general_software", "creator_c2pa_shield"],
            core_values_mode="statutory_floor_only", covenant_confirmation="I ACCEPT"))
        persist_autopilot_state(self.root, dict(installed=False, watch_scope="all_files"))
        self.until = int(time.time()) + 600
        self.provider = "youtube_studio"
        self.access = Access(self.provider, "one", "sample", "creator", "v1", self.until, "publish",
                             frozenset({"general"}), frozenset({"public"}))
        self.host = Mock(return_value=(self.access,))
        self.studio = CommandCenterStudio(self.root, account_source=self.host)
        self.conn = self.studio.connections
        for name in ("one", "two"):
            self.conn.select(self.provider, name, enabled=True)
        self.connected = ConnectedRelease(self.conn, self.policy)
        self.record = RightsEvidence(EvidenceStatus.OWNERSHIP_DECLARED, ORIGINAL, frozenset({"video"}),
                                     account="one", destination=self.provider, origin="creator",
                                     asset_sha256=self.asset.digest)
        self.library = self.connected.library
        self.library.record(self.record)
        options = choices(self.conn)
        self.ids = {row["label"].split(" · ")[-1]: row["id"] for row in options["accounts"]}
        self.files = {row["label"]: row["id"] for row in options["files"]}
        self.params = dict(accounts=[self.ids["one"]], files=[self.files[self.asset.name]],
                           software=[], text_only=False, draft="Test caption")
        self.draft = Release("sample", "post", "video", "one", "general", "public",
                             "Test caption", "now", self.asset.data, self.provider)
        self.sender = Mock(return_value=True)
        self.addCleanup(self.sender.assert_not_called)

    def policy(self, release):
        return Review("creator", "solo_owner", "local", release.fingerprint(), self.until,
                      (Rule("service", "platform", True),))

    def source(self):
        return self.draft, SourceAsset(self.asset), ()

    def view(self, **changes):
        return launch_coordinator.review(self.studio, self.params | changes)

    def test_bound_declaration_does_not_clear_another_account_or_global_command(self):
        result = self.view(accounts=list(self.ids.values()), software=["git"])
        first, second, software = result["rows"]
        self.assertEqual(first["status"], "checked", first)
        self.assertIn("GATE_4_ORIGINAL_REQUIRED", second["reasons"])
        self.assertIn("GATE_4_UNSIGNED_SYNTHETIC_MEDIA", software["reasons"])
        self.assertEqual([r["id"] for r in result["coordination"]["drafts"]], [self.ids["one"]])
        self.assertFalse(gate(self.root, destination=self.provider)["allowed"])
        selection = Selection.for_assets(self.provider, "one", [self.asset.digest], [self.record])
        self.assertFalse(gate(self.root, "git push", destination=self.provider, media_selection=selection)["allowed"])
        self.assertFalse(gate(self.root, destination="website", media_selection=selection)["allowed"])
        self.assertFalse(gate(self.root, destination=self.provider,
                              media_selection=replace(selection, records=()))["allowed"])

    def test_audit_and_draft_bound_to_current_declaration(self):
        result = self.view()
        token = result["coordination"]["revision"]
        def get(action):
            request = dict(action=action, revision=token)
            if action == "drafts":
                request["outputs"] = self.params["accounts"]
            return launch_coordinator.download(self.studio, self.params, request)[1]
        with ZipFile(BytesIO(get("audit"))) as archive:
            raw = archive.read("review.json")
            row, = json.loads(raw)["outputs"]
            self.assertTrue(row["local_checks_passed"])
            self.assertEqual((row["originals_declared"], row["provenance_markers_detected"]), (1, 0))
            self.assertFalse(row["origin_verified"])
            self.assertNotIn(ORIGINAL.encode(), raw)
            self.assertNotIn(self.asset.name.encode(), raw)
        with ZipFile(BytesIO(get("drafts"))) as outer:
            with ZipFile(BytesIO(outer.read(outer.namelist()[0]))) as inner:
                proof = json.loads(inner.read("CHECKS.json"))
                self.assertFalse(proof["publishing_authorized"])
                self.assertEqual(inner.read(proof["assets"][0]["member"]), self.asset.data)
        self.library.withdraw(self.record)
        for action in ("drafts", "audit"):
            with self.assertRaises(ValueError):
                get(action)

    def test_legacy_ownership_and_conflicting_records_stay_separate(self):
        self.library.withdraw(self.record)
        legacy = replace(self.record, reference="Creator declaration")
        self.library.record(legacy)
        row, = self.view()["rows"]
        self.assertIn("GATE_4_ORIGINAL_REQUIRED", row["reasons"])
        self.assertEqual(row["working_copy"]["originals_declared"], 0)
        self.library.record(self.record)
        row, = self.view()["rows"]
        self.assertIn("GATE_4_MEDIA_CONFLICT", row["reasons"])
        self.assertNotIn("bundle", row)

    def test_other_file_and_contradictory_rights_hint(self):
        self.library.record(replace(self.record, asset_sha256=self.other.digest))
        row, = self.view(files=list(self.files.values()))["rows"]
        self.assertIn("GATE_4_MEDIA_CONFLICT", row["reasons"])
        self.assertNotIn("bundle", row)
        self.assertEqual(self.view()["checked"], 1)

    def test_conflicting_or_unreadable_sidecars_hold(self):
        path = self.root / "clip.wav.c2pa.json"
        path.write_text('{"digitalSourceType":"trainedAlgorithmicMedia"}')
        self.assertIn("GATE_4_MEDIA_CONFLICT", self.view()["rows"][0]["reasons"])
        path.write_text('{"active_manifest": null}')
        self.assertIn("GATE_4_MEDIA_RECHECK", self.view()["rows"][0]["reasons"])

    def test_replacements_must_pass_their_own_review(self):
        row, = self.view(files=[self.files[self.other.name]])["rows"]
        self.assertTrue(row["bundle"]["swaps"])
        self.library.withdraw(self.record)
        self.library.record(replace(self.record, reference="Creator declaration"))
        row, = self.view(files=[self.files[self.other.name]])["rows"]
        self.assertNotIn("bundle", row)
        self.assertNotIn("alternative", row)

    def test_strict_and_unavailable_checks_hold(self):
        state = creator_standards.snapshot(self.root)
        creator_standards.update(self.root, dict(action="set_standard", revision=state["revision"], level="strict"))
        row, = self.view()["rows"]
        self.assertIn("GATE_4_UNSIGNED_SYNTHETIC_MEDIA", row["reasons"])
        with patch("bootstrap.media_provenance.check_selection", side_effect=OSError):
            row, = self.view()["rows"]
            self.assertIn("GATE_4_MEDIA_RECHECK", row["reasons"])

    def test_handoff_rechecks_rules_access_and_evidence(self):
        first = self.connected.prepare(self.source)
        self.assertEqual(first.decision.status, "eligible", first.decision)
        for review in (replace(first.review, role="team_publisher"),
                       replace(first.review, rules=(Rule("policy", "organization", False),))):
            with patch.object(self.connected, "policy", return_value=review):
                self.assertNotEqual(self.connected.prepare(self.source).decision.status, "eligible")
        self.host.return_value = (replace(self.access, permission="read"),)
        self.assertEqual(self.connected.dispatch(first, self.source, self.sender).status, "held")
        self.host.return_value = (self.access,)
        self.library.withdraw(self.record)
        self.assertEqual(self.connected.dispatch(first, self.source, self.sender).status, "held")

    def test_edited_media_invalidates_review_and_handoff(self):
        first = self.connected.prepare(self.source)
        self.assertEqual(first.decision.status, "eligible")
        (self.root / self.asset.name).write_bytes(self.other.data)
        self.assertIn("MEDIA_CHANGED", self.view()["rows"][0]["reasons"])
        self.assertEqual(self.connected.dispatch(first, self.source, self.sender).status, "held")
