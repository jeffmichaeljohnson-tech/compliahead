"""First-run contracts against temporary, synthetic workspaces."""
from io import BytesIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from apps.autopilot.binder_organizer import AutopilotOrganizer
from apps.autopilot.binder_verifier import verify_binder_zip
from apps.command_center.server import CommandCenterStudio
from apps.desktop_shell.deep_link_router import parse_and_validate_deep_link, studio_navigation_path
from bootstrap import policy_review
from bootstrap.creator_connections import ROUTES
from bootstrap.repo_recon import POLICY_LIMIT


class FirstRun(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.studio = CommandCenterStudio(self.root)
        self.scope = {"mode": "workspace_only", "selected_folders": ["site"], "regions": ["us", "eu"]}

    def request(self, route, payload=None, status=200):
        headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                   "X-CompliAhead-CSRF": self.studio.csrf_token}
        code, _, body = self.studio.dispatch_request("GET" if payload is None else "POST",
            "/api/autopilot/" + route, headers, b"" if payload is None else json.dumps(payload).encode())
        self.assertEqual(code, status, body[:120])
        return json.loads(body)

    def test_empty_project_is_not_a_perfect_score(self):
        result = self.request("onboard-install", {"watch_scope": "all_files", "regions": ["us", "eu"]})
        org = result["organizer"]
        self.assertEqual(len(org["binder_deliverables"]), 5)
        evidence = org["scan_evidence"]
        self.assertEqual(evidence["result"], "EMPTY")
        for key in ("files_seen", "source_file_count", "text_files_read", "control_count", "verified_count"):
            self.assertEqual(evidence[key], 0)
        self.assertIsNone(org["completion_percent"])
        archive = AutopilotOrganizer.from_saved_state(self.root).build_auditor_pack_zip_bytes()
        with ZipFile(BytesIO(archive)) as bundle:
            self.assertIsNone(bundle.testzip())
            manifest = json.loads(bundle.read("MANIFEST_SHA256.json"))
            self.assertEqual(manifest["scan_evidence"], evidence)
            soa = json.loads(bundle.read("audit_binder/03_ISO_42001_SOA_AND_READINESS.json"))
            oracle = soa["iso_42001_controls_oracle"]
            self.assertFalse(oracle["all_verified"])
            self.assertIsNone(oracle["completion_percent"])
        self.assertEqual(verify_binder_zip(archive, self.root)["reported_scan"]["control_count"], 0)

    def test_folder_checks_are_non_creating_and_check_each_selection(self):
        (self.root / "site").mkdir()
        (self.root / "site" / "node_modules").mkdir()
        self.assertEqual(self.request("check-folder", {"folder": "site"})["folder"], "site/")
        for bad in ("absent", "../outside", "site/node_modules", "site/missing", ""):
            self.request("check-folder", {"folder": bad}, 400)
        self.request("onboard-install", {"selected_folders": ["site", "absent"]}, 400)
        self.assertFalse((self.root / "absent").exists())
        self.assertTrue(self.request("status")["can_start_scan"])

    def test_scoped_scan_counts_and_state_markets_persist(self):
        before = self.request("status")["state_markets"]
        self.assertEqual(len(before["options"]), 51)
        (self.root / "site").mkdir()
        (self.root / "site" / "sample.py").write_text("example = 1", encoding="utf-8")
        (self.root / "outside.py").write_text("other = 2", encoding="utf-8")
        markets = {"states": ["CA", "CO", "DC"], "revision": before["revision"]}
        request = {"cpu_mode": "balanced", "first_scope": self.scope, "state_markets": markets}
        response = self.request("scan-now", request)
        scan = response["organizer"]["scan_evidence"]
        self.assertEqual((scan["files_seen"], scan["text_files_read"], scan["source_file_count"]), (1, 1, 1))
        self.assertEqual(scan["result"], "SELECTED_FOLDERS")
        saved = self.request("status")
        self.assertTrue(saved["onboarding_state"]["v5_setup_completed"])
        self.assertEqual(saved["state_markets"]["states"], markets["states"])
        self.assertEqual(policy_review.snapshot(self.root)["states"], markets["states"])
        self.request("onboard-install", {"selected_folders": ["site"], "regions": ["us"],
                                        "state_markets": markets}, 409)
        self.assertEqual(self.request("status")["state_markets"], saved["state_markets"])

    def test_changed_markets_preserve_answers(self):
        payload = {"watch_scope": "all_files", "regions": ["us"],
                   "state_markets": {"states": ["NY"], "revision": None}}
        self.request("onboard-install", payload)
        saved = policy_review.snapshot(self.root)
        facts = saved["facts"].copy()
        facts[next(iter(facts))] = False
        saved = policy_review.update(self.root, {"action": "save", "revision": saved["revision"],
                                                 "states": saved["states"], "facts": facts})
        payload["state_markets"] = {"states": ["CA", "NY"], "revision": saved["revision"]}
        self.request("onboard-install", payload)
        self.assertEqual(policy_review.snapshot(self.root)["facts"], facts)

    def test_invalid_state_cannot_start_scan(self):
        for states in (["ZZ"], ["CA", "CA"], "CA"):
            self.request("onboard-install", {"watch_scope": "all_files", "regions": ["us"],
                         "state_markets": {"states": states, "revision": None}}, 400)
        self.assertTrue(self.request("status")["can_start_scan"])

    def test_no_completion_flag_after_scan_error(self):
        with patch.object(AutopilotOrganizer, "_scan", side_effect=OSError("Synthetic read failure")):
            out = self.request("onboard-install", {"watch_scope": "all_files"}, 503)
            self.assertEqual(out["error"], "SCAN_UNCONFIRMED")
        self.assertFalse(self.request("status")["onboarding_state"].get("v5_setup_completed"))

    def test_large_source_is_counted_separately(self):
        (self.root / "site").mkdir()
        with (self.root / "site" / "large.py").open("wb") as stream:
            stream.truncate(POLICY_LIMIT + 1)
        org = self.request("scan-now", {"cpu_mode": "balanced", "first_scope": self.scope})["organizer"]
        e = org["scan_evidence"]
        self.assertEqual((e["source_file_count"], e["text_files_read"], e["oversized_count"]), (1, 0, 1))
        self.assertEqual(e["result"], "INCOMPLETE")

    def test_drafts_are_review_examples_and_stale_copies_are_excluded(self):
        result = self.request("onboard-install", {"watch_scope": "all_files", "regions": ["us", "eu"]})
        org = AutopilotOrganizer.from_saved_state(self.root)
        self.assertEqual(len(result["organizer"]["staged_fixes"]), 4)
        privacy = org.fixes_dir / "PRIVACY_AI_DISCLOSURE_SYNC.md"
        self.assertIn("Confirm the data", privacy.read_text(encoding="utf-8"))
        self.assertIn("Check each output", (org.fixes_dir / "TERMS_TRANSPARENCY_CLAUSE.md").read_text(encoding="utf-8"))
        privacy.write_text("changed since scan", encoding="utf-8")
        self.request("apply-fixes", {}, 409)
        self.assertFalse((org.applied_dir / privacy.name).exists())
        self.request("onboard-install", {"watch_scope": "all_files", "auto_stage_fixes": False})
        org = AutopilotOrganizer.from_saved_state(self.root)
        with ZipFile(BytesIO(org.build_auditor_pack_zip_bytes())) as archive:
            self.assertFalse(any(name.startswith("auto_fixes/") for name in archive.namelist()))
        self.assertEqual(self.request("apply-fixes", {})["applied_count"], 0)

    def local_verify(self):
        headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                   "X-CompliAhead-CSRF": self.studio.csrf_token}
        code, _, raw = self.studio.dispatch_request("POST", "/api/auditor/verify-binder", headers,
                                                    b'{"use_local_binder":true}')
        return code, json.loads(raw)

    def check_no_implicit_scan(self):
        with patch.object(AutopilotOrganizer, "_scan", side_effect=AssertionError("implicit scan")):
            for action in ("deliverable?id=example", "fix-preview?id=example"):
                with self.subTest(action=action):
                    self.request(action, status=409)
            with self.subTest(action="pack"):
                self.binder_zip(409)
            with self.subTest(action="verify"):
                self.assertEqual(self.local_verify()[0], 409)
            with self.subTest(action="apply"):
                self.request("apply-fixes", {}, 409)
            with self.subTest(action="single"):
                self.request("apply-fix", {"id": "draft", "expected_sha256": "0" * 64}, 409)

    def test_draft_and_missing_summary_do_not_start_a_scan(self):
        (self.root / "site").mkdir()
        (self.root / "site" / "included.py").write_text("sample = 1", encoding="utf-8")
        (self.root / "outside.py").write_text("other = 1", encoding="utf-8")
        self.request("onboarding-state", {"state": {"watch_scope": "workspace_only", "selected_folders": ["site"]}})
        self.check_no_implicit_scan()
        org = AutopilotOrganizer.from_saved_state(self.root)
        self.assertFalse(org.summary_path.exists())
        self.assertFalse(org.applied_dir.exists())
        self.request("scan-now", {"first_scope": self.scope, "cpu_mode": "balanced"})
        self.assertEqual(self.binder_zip(200)["scan_evidence"]["source_file_count"], 1)
        current = AutopilotOrganizer.from_saved_state(self.root)
        current.summary_path.rename(current.summary_path.with_suffix(".old"))
        self.check_no_implicit_scan()

    def test_unconfigured_project_cannot_reuse_prior_full_project_binder(self):
        AutopilotOrganizer(self.root).build_full_audit_binder()
        self.check_no_implicit_scan()

    def test_incomplete_or_changed_packs_require_rescan(self):
        self.request("onboard-install", {"watch_scope": "all_files"})
        org = AutopilotOrganizer.from_saved_state(self.root)
        for key, directory in (("binder_deliverables", org.binder_dir), ("staged_fixes", org.fixes_dir)):
            entry = self.binder_zip(200)[key][0]
            file = directory / entry["filename"]
            file.rename(file.with_suffix(".old"))
            for condition in ("missing", "changed"):
                with self.subTest(key=key, condition=condition):
                    if condition == "changed":
                        file.write_bytes(b"synthetic change")
                    with patch.object(AutopilotOrganizer, "_scan", side_effect=AssertionError("implicit scan")):
                        self.assertEqual(self.binder_zip(409)["error"], "BINDER_CHANGED")
                        self.assertEqual(self.local_verify(), (409, {"error": "BINDER_CHANGED"}))
            self.request("scan-now", {"expected_scope": org.scope})
            self.assertTrue(self.local_verify()[1]["digests_ok"])

    def test_conflicting_saved_scan_times_require_explicit_rescan(self):
        (self.root / "site").mkdir()
        self.request("scan-now", {"first_scope": self.scope, "cpu_mode": "balanced"})
        org = AutopilotOrganizer.from_saved_state(self.root)
        summary = json.loads(org.summary_path.read_text(encoding="utf-8"))
        summary["last_organized_epoch"] += 1
        org.summary_path.write_text(json.dumps(summary), encoding="utf-8")
        self.assertEqual(self.request("status")["organizer"]["status"], "SCAN_ERROR")
        self.check_no_implicit_scan()
        self.request("scan-now", {"expected_scope": org.scope})
        self.assertEqual(self.request("status")["organizer"]["status"], "PARTIAL")
        self.assertTrue(self.local_verify()[1]["clauses_ok"])

    def test_replacing_a_directory_at_the_same_path_requires_a_new_scan(self):
        site = self.root / "site"
        site.mkdir()
        (site / "sample.py").write_text("sample = 1", encoding="utf-8")
        self.request("scan-now", {"first_scope": self.scope, "cpu_mode": "balanced"})
        manifest = self.binder_zip(200)
        self.assertNotIn("_folder_stamp", manifest)
        local_scope = self.request("status")["organizer"]["scan_scope"]
        site.rename(self.root / "previous")
        site.mkdir()
        self.assertEqual(self.request("status")["organizer"]["status"], "SCAN_ERROR")
        self.check_no_implicit_scan()
        # A public scope summary cannot identify the folders to rescan.
        self.assertEqual(manifest["scan_scope"], {"mode": "workspace_only", "folder_count": 1})
        denied = self.request("scan-now", {"expected_scope": manifest["scan_scope"]}, 409)
        self.assertEqual(denied["error"], "SCAN_SCOPE_CHANGED")
        self.assertEqual(self.request("status")["organizer"]["scan_scope"], local_scope)
        self.request("scan-now", {"expected_scope": local_scope})
        self.assertEqual(self.binder_zip(200)["scan_evidence"]["source_file_count"], 0)

    def test_duplicate_manifest_entry_is_refused_before_signing(self):
        self.request("onboard-install", {"watch_scope": "all_files"})
        org = AutopilotOrganizer.from_saved_state(self.root)
        summary = json.loads(org.summary_path.read_bytes())
        summary["binder_deliverables"].append(summary["binder_deliverables"][0])
        org.summary_path.write_text(json.dumps(summary), encoding="utf-8")
        with patch("apps.autopilot.binder_templates.build_manifest_signature", return_value=b"{}") as sign, \
                patch("apps.command_center.surface_routes.resolve_noninteractive_authority_signer",
                      return_value=(object(), "OK")):
            self.assertEqual(self.binder_zip(409)["error"], "BINDER_CHANGED")
            sign.assert_not_called()

    def binder_zip(self, expected):
        code, headers, raw = self.studio.dispatch_request("GET", "/api/autopilot/binder.zip",
                                                    {"Host": "localhost:8430"}, b"")
        self.assertEqual(code, expected)
        if expected == 200:
            self.assertIn("no-store", headers["Cache-Control"])
            with ZipFile(BytesIO(raw)) as archive:
                self.assertIsNone(archive.testzip())
                return json.loads(archive.read("MANIFEST_SHA256.json"))
        self.assertFalse(raw.startswith(b"PK"))
        return json.loads(raw)

    def test_failed_rescan_blocks_cached_download_and_local_verification_until_success(self):
        (self.root / "one.py").write_text("x = 1", encoding="utf-8")
        self.request("onboard-install", {"watch_scope": "all_files"})
        self.assertEqual(self.binder_zip(200)["scan_evidence"]["source_file_count"], 1)
        scope = self.request("status")["organizer"]["scan_scope"]
        (self.root / "two.py").write_text("y = 2", encoding="utf-8")
        with patch.object(AutopilotOrganizer, "_scan", side_effect=OSError("synthetic")):
            self.request("scan-now", {"expected_scope": scope}, 503)
        self.studio = CommandCenterStudio(self.root)
        with patch.object(AutopilotOrganizer, "_scan", side_effect=AssertionError("unexpected scan")):
            for route in ("status", "binder"):
                org = self.request(route)["organizer"]
                self.assertEqual(org["status"], "SCAN_ERROR")
                self.assertFalse(org["binder_deliverables"])
            self.assertEqual(self.binder_zip(409)["error"], "SCAN_UNCONFIRMED")
            headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                       "X-CompliAhead-CSRF": self.studio.csrf_token}
            code, _, raw = self.studio.dispatch_request("POST", "/api/auditor/verify-binder", headers,
                                                       b'{"use_local_binder":true}')
            self.assertEqual((code, json.loads(raw)["error"]), (409, "SCAN_UNCONFIRMED"))
        self.request("scan-now", {"expected_scope": scope})
        self.assertEqual(self.binder_zip(200)["scan_evidence"]["source_file_count"], 2)

    def test_missing_saved_folder_blocks_rescan_and_export_until_restored_and_rescanned(self):
        for name in ("site", "assets"):
            (self.root / name).mkdir()
            (self.root / name / "sample.py").write_text("x = 1", encoding="utf-8")
        (self.root / "unselected.py").write_text("other = 2", encoding="utf-8")
        selected = dict(self.scope, selected_folders=["site", "assets"])
        initial = self.request("scan-now", {"cpu_mode": "balanced", "first_scope": selected})
        scope = initial["organizer"]["scan_scope"]
        self.assertEqual(self.binder_zip(200)["scan_evidence"]["source_file_count"], 2)
        (self.root / "assets").rename(self.root / "moved")
        self.assertEqual(self.binder_zip(409)["error"], "FOLDER_UNAVAILABLE")
        with patch.object(AutopilotOrganizer, "_scan", side_effect=AssertionError("incomplete selection")):
            failed = self.request("scan-now", {"expected_scope": scope}, 409)
        self.assertEqual(failed["error"], "FOLDER_UNAVAILABLE")
        self.assertEqual(self.request("status")["organizer"]["status"], "FOLDER_UNAVAILABLE")
        self.assertFalse((self.root / "assets").exists())
        (self.root / "moved").rename(self.root / "assets")
        self.binder_zip(409)
        self.request("scan-now", {"expected_scope": scope})
        self.assertEqual(self.binder_zip(200)["scan_evidence"]["source_file_count"], 2)

    def test_folder_moved_during_scan_does_not_publish_a_partial_set(self):
        (self.root / "site").mkdir()
        scan = AutopilotOrganizer._scan
        def move_after_read(organizer):
            result = scan(organizer)
            (self.root / "site").rename(self.root / "moved")
            return result
        with patch.object(AutopilotOrganizer, "_scan", move_after_read):
            failure = self.request("scan-now", {"cpu_mode": "balanced", "first_scope": self.scope}, 409)
        self.assertEqual(failure["error"], "FOLDER_UNAVAILABLE")
        self.assertFalse(self.request("status")["onboarding_state"].get("v5_setup_completed"))
        self.binder_zip(409)

    def test_first_scan_retry_completes_only_for_successful_saved_scope(self):
        (self.root / "site").mkdir()
        (self.root / "site" / "example.py").write_text("x = 1", encoding="utf-8")
        payload = {"cpu_mode": "balanced", "first_scope": self.scope,
                   "state_markets": {"states": ["CO"], "revision": None}}
        with patch.object(AutopilotOrganizer, "_scan", side_effect=OSError("synthetic")):
            self.request("scan-now", payload, 503)
            self.studio = CommandCenterStudio(self.root)
            status = self.request("status")
            scope = status["organizer"]["scan_scope"]
            self.request("scan-now", {"expected_scope": {"mode": "all_files", "selected_folders": []}}, 409)
            self.request("scan-now", {"expected_scope": scope}, 503)
            self.assertFalse(self.request("status")["onboarding_state"].get("v5_setup_completed"))
        self.request("scan-now", {"expected_scope": scope})
        status = self.request("status")
        self.assertTrue(status["onboarding_state"]["v5_setup_completed"])
        self.assertEqual(status["state_markets"]["states"], ["CO"])
        self.assertEqual(status["organizer"]["scan_scope"], scope)

    def select_level(self, mode, expected=200):
        headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                   "X-CompliAhead-CSRF": self.studio.csrf_token}
        code, _, body = self.studio.dispatch_request(
            "POST", "/api/compliance-mode", headers, json.dumps({"compliance_mode": mode}).encode())
        self.assertEqual(code, expected)
        return json.loads(body)

    def test_setup_preserves_saved_level_across_team_sizes(self):
        for mode, scale in (("emergency", "solo"), ("enterprise", "startup"), ("skip", "enterprise"),
                            ("builder", "solo"), ("shield", "startup")):
            with self.subTest(mode=mode, scale=scale):
                self.select_level(mode)
                out = self.request("onboard-install", {"watch_scope": "all_files", "scale": scale})
                self.assertEqual(out["covenant_preview"]["compliance_tier"], mode)
                self.studio = CommandCenterStudio(self.root)
                status = self.request("status")
                self.assertEqual(status["selected_compliance_mode"], mode)
                self.assertEqual(status["onboarding_state"]["compliance_mode"], mode)

    def test_retry_respects_newer_level(self):
        with patch.object(AutopilotOrganizer, "_scan", side_effect=OSError("synthetic")):
            self.request("onboard-install", {"watch_scope": "all_files", "compliance_tier": "builder"}, 503)
        scope = self.request("status")["organizer"]["scan_scope"]
        self.select_level("emergency")
        self.request("scan-now", {"expected_scope": scope})
        draft = self.request("status")["onboarding_state"]
        self.assertTrue(draft["v5_setup_completed"])
        self.assertEqual(draft["compliance_mode"], "emergency")
        self.assertIsNone(draft.get("pending_setup_tier"))

    def test_wizard_retry_retains_mode_and_no_automatic_completion(self):
        with patch.object(AutopilotOrganizer, "_scan", side_effect=OSError("synthetic")):
            self.request("onboard-install", {"watch_scope": "all_files", "compliance_tier": "emergency"}, 503)
        scope = self.request("status")["organizer"]["scan_scope"]
        self.request("scan-now", {})
        self.assertFalse(self.request("status")["onboarding_state"].get("v5_setup_completed"))
        self.request("scan-now", {"expected_scope": scope})
        draft = self.request("status")["onboarding_state"]
        self.assertTrue(draft["v5_setup_completed"])
        self.assertEqual(draft["compliance_mode"], "emergency")

    def test_interrupted_report_write_blocks_export_across_restart(self):
        self.request("onboard-install", {"watch_scope": "all_files"})
        self.binder_zip(200)
        with patch("apps.autopilot.binder_organizer.write_regular_file_atomic", side_effect=OSError("synthetic")):
            self.request("scan-now", {"expected_scope": {"mode": "all_files", "selected_folders": []}}, 503)
        self.studio = CommandCenterStudio(self.root)
        self.binder_zip(409)
        self.assertEqual(self.request("status")["organizer"]["status"], "SCAN_ERROR")
        self.request("scan-now", {"expected_scope": {"mode": "all_files", "selected_folders": []}})
        self.binder_zip(200)

    def test_replacing_saved_folder_with_file_never_exports_empty_binder(self):
        site = self.root / "site"
        site.mkdir()
        self.request("scan-now", {"cpu_mode": "balanced", "first_scope": self.scope})
        site.rename(self.root / "original")
        site.write_text("regular file", encoding="utf-8")
        self.binder_zip(409)
        self.assertFalse(self.request("status")["organizer"]["binder_deliverables"])

    def test_launch_and_connections(self):
        popup = (ROOT / "platforms/browser_extension/popup.html").read_text(encoding="utf-8")
        url = popup.split('id="openStudioDeepLink" href="')[1].split('"')[0]
        self.assertEqual(studio_navigation_path(parse_and_validate_deep_link(url)), "/?view=onboarding")
        markup = (ROOT / "apps/command_center/static/index.html").read_text(encoding="utf-8")
        self.assertNotIn("data-cloud-scope", markup)
        self.assertIn('id="setup-editors"', markup)
        self.assertIn('id="setup-destinations"', markup)
        for key in ("github_actions", "openai_gpt_and_agents_sdk"):
            self.assertEqual(ROUTES[key], "reference")
