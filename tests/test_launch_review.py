"""Joint launch previews against real, temporary project and permission settings."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot.os_service import persist_autopilot_state
from bootstrap.connected_release import SourceAsset
from dataclasses import replace
from bootstrap.launch_review import choices, review_launch, SOFTWARE
from bootstrap.release_assets import Asset, EvidenceStatus, ReleasePreparationError, RightsEvidence
from tests.test_media_metadata import riff, wave
from tests import test_connected_release as fixtures


class LaunchProject:
    def setUp(self):
        project = self.project = fixtures.ConnectedTests()
        self.addCleanup(project.doCleanups)
        self.asset = Asset("launch.wav", wave(riff(b"IART", b"Sample demo")))
        project.initial_assets = (self.asset,)
        project.setUp()
        self.root = project.root
        self.connections = project.studio.connections
        self.site = ("website", "https://creator.example")
        self.connections.select(*self.site, enabled=True)
        self.evidence = RightsEvidence(EvidenceStatus.LICENSED, "Proof", frozenset({"video"}),
                                       "Sample score", requires_attribution=True, destination=project.channel[0],
                                       account=project.channel[1], asset_sha256=self.asset.digest)
        self.library = project.connected.library
        self.library.record(self.evidence)
        options = choices(self.connections)
        self.video, = [r["id"] for r in options["accounts"] if r["label"].startswith("YouTube")]
        self.web, = [r["id"] for r in options["accounts"] if r["label"].startswith("Website")]
        self.selection = dict(draft="Launch description", accounts=[self.video, self.web],
                              files=[options["files"][0]["id"]], software=["npm"], text_only=False)

    def review(self, **kwargs):
        return review_launch(self.connections, **(self.selection | kwargs))


class ReviewTests(LaunchProject, unittest.TestCase):
    def test_account_and_package_results_are_independent(self):
        self.project.host.reset_mock()
        result = self.review()
        self.assertTrue(result["preview_only"])
        video, site, package = result["rows"]
        self.assertEqual(video["missing"], ["Sample score"])
        self.assertEqual(video["reasons"], ["MISSING_CREDITS"])
        self.assertEqual(site["reasons"], ["unresolved"])
        self.assertEqual(package["status"], "checked")
        self.assertEqual(result["checked"], 1)
        repeat = self.review(draft="Launch description\n\nSample score")
        self.assertEqual(repeat["checked"], 2)
        self.assertEqual(repeat["rows"][0]["attribution"], "present")
        self.assertEqual(repeat["rows"][1]["attribution"], "review")
        self.project.sender.assert_not_called()
        self.project.host.assert_not_called()

    def test_all_software_previews_use_the_real_gate(self):
        results = self.review(accounts=[], files=[], draft="", software=list(SOFTWARE))
        self.assertEqual(results["checked"], len(SOFTWARE))
        (self.root / "added.txt").write_text("temporary change")
        after = self.review(accounts=[], files=[], draft="", software=["git"])
        self.assertIn("GATE_2_WORM_FIM_DRIFT", after["rows"][0]["reasons"])
        self.assertNotIn("added.txt", str(after))

    def test_no_stale_matches_or_account_rebinding(self):
        self.connections.select(*self.site, enabled=False)
        self.connections.select(*self.site, enabled=True)
        self.assertEqual(self.review()["rows"][1]["reasons"], ["ACCOUNT_CHANGED"])
        self.library.withdraw(self.evidence)
        self.assertEqual(self.review()["rows"][0]["reasons"], ["unresolved"])
        (self.root / self.asset.name).write_bytes(wave())
        new = self.review()["rows"][0]
        self.assertIn("MEDIA_CHANGED", new["reasons"])
        self.assertEqual(new["missing"], [])

    def test_incomplete_checks_are_held(self):
        for result in ({}, {"allowed":True,"blocking_reasons":["unexpected"]},
                       {"allowed":False, "blocking_reasons":[]}):
            with patch("bootstrap.launch_review.evaluate_project_publish_readiness", return_value=result):
                row, = self.review(accounts=[self.video], files=[], text_only=True, software=[])["rows"]
                self.assertEqual(row["reasons"], ["CHECK_UNAVAILABLE"])
        with patch("bootstrap.launch_review.command_review", return_value={"status":"NOT_A_RELEASE","allowed":True}):
            self.assertEqual(self.review()["rows"][2]["status"], "held")

    def test_text_only_and_reference_destinations(self):
        self.connections.select("instagram", "demo", enabled=True)
        ref, = [r for r in choices(self.connections)["accounts"] if not r["supported"]]
        first, other = self.review(files=[], accounts=[self.video, ref["id"]], text_only=True, software=[])["rows"]
        self.assertEqual(first["status"], "checked")
        self.assertEqual(other["reasons"], ["REFERENCE_ONLY"])

    def test_folder_limits_do_not_run_project_checks(self):
        persist_autopilot_state(self.root, dict(watch_scope="workspace_only",onboarding_profile={}))
        with patch("bootstrap.launch_review.evaluate_project_publish_readiness") as gate, \
                patch("bootstrap.launch_review.command_review") as cmd:
            result = self.review()
            self.assertEqual(result["checked"], 0)
            self.assertTrue(all("SCOPE_REQUIRED" in r["reasons"] for r in result["rows"]))
            gate.assert_not_called()
            cmd.assert_not_called()

    def test_host_checks_are_not_answered_by_a_draft(self):
        with patch("bootstrap.launch_review.release_context", return_value=("v1", ("ENDORSEMENT_PLACEMENT",))):
            row = self.review(draft="Sample score")["rows"][0]
            self.assertEqual(row["attribution"], "present")
            self.assertEqual(row["reasons"], ["HOST_CHECKS"])
            self.assertEqual(row["checks"], ["ENDORSEMENT_PLACEMENT"])

    def test_conflicting_document_on_duplicate_stops_connected_delivery(self):
        draft = replace(self.project.draft, content=self.asset.data)
        def source():
            return draft, SourceAsset(self.asset), ()
        old = self.project.connected.prepare(source)
        self.assertEqual(old.decision.status, "eligible")
        (self.root / "copy.wav").write_bytes(self.asset.data)
        (self.root / "copy.license.json").write_text('{"sha256":"' + "f"*64 + '"}')
        with self.assertRaises(ReleasePreparationError) as held:
            self.project.connected.prepare(source)
        self.assertIn("conflict", held.exception.reasons)
        outcome = self.project.connected.dispatch(old, source, self.project.sender)
        self.assertEqual(outcome.status, "held")
        self.project.sender.assert_not_called()
