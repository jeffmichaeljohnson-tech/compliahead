"""Regression tests for explicit level selection during first scan."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from apps.command_center.server import CommandCenterStudio
from apps.autopilot.binder_organizer import AutopilotOrganizer

inferred_anger_or_yelling: bool = False


class FirstScanTier(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.body = {"cpu_mode": "balanced", "first_scope": {
            "mode": "all_files", "regions": ["us"], "selected_folders": []}}

    def call(self, root, route, body=None, expected=200):
        studio = CommandCenterStudio(root)
        headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                   "X-CompliAhead-CSRF": studio.csrf_token}
        code, _, raw = studio.dispatch_request("GET" if body is None else "POST", "/api/" + route,
                                               headers, b"" if body is None else json.dumps(body).encode())
        self.assertEqual(code, expected, raw[:120])
        return json.loads(raw)

    def test_tray_chooser_cannot_overwrite_newer_studio_choice(self):
        route = "compliance-mode"
        tray = self.call(self.root, route)
        self.assertEqual(tray["level_revision"], "0")
        studio = self.call(self.root, route, {"compliance_mode": "enterprise", "level_revision": "0"})
        self.assertNotEqual(studio["level_revision"], "0")
        self.assertEqual(studio["level_revision"], self.call(self.root, "autopilot/status")["level_revision"])
        stale = {"compliance_mode": "builder", "level_revision": tray["level_revision"]}
        self.assertEqual(self.call(self.root, route, stale, 409)["error"], "LEVEL_CHANGED")
        self.assertEqual(self.call(self.root, route)["compliance_mode"], "enterprise")
        stale["level_revision"] = studio["level_revision"]
        self.assertEqual(self.call(self.root, route, stale)["compliance_mode"], "builder")

    def test_first_scan_uses_saved_cpu_and_draft_preferences_after_reopen(self):
        for cpu, stage in (("all_cores", False), ("balanced", True)):
            with self.subTest(cpu=cpu, stage=stage):
                root = self.root / cpu
                root.mkdir()
                (root / "app.py").write_text("import openai\n")
                first = dict(self.body, cpu_mode=cpu, auto_stage_fixes=stage)
                self.call(root, "autopilot/scan-now", first)
                saved = self.call(root, "autopilot/status")
                self.assertEqual(saved["service"]["cpu_mode"], cpu)
                self.assertIs(saved["service"]["onboarding_profile"]["auto_stage_fixes"], stage)
                self.assertFalse(saved["worker"]["worker_running"])
                again = self.call(root, "autopilot/scan-now", {"expected_scope": saved["organizer"]["scan_scope"]})
                self.assertIs(again["organizer"]["auto_stage_fixes"], stage)
                self.assertEqual(bool(again["organizer"]["staged_fixes"]), stage)

    def test_invalid_shortcut_preferences_never_create_a_scan(self):
        for patch in ({"auto_stage_fixes": "false"}, {"auto_stage_fixes": 0}, {"cpu_mode": "fast"},
                      {"cpu_mode": None}, {"always_on": True}):
            self.call(self.root, "autopilot/scan-now", {**self.body, **patch}, 400)
        self.call(self.root, "autopilot/scan-now", {"auto_stage_fixes": False}, 400)
        self.assertTrue(self.call(self.root, "autopilot/status")["can_start_scan"])

    def test_quick_preferences_never_complete_a_scan_or_clear_a_pending_tier(self):
        save = "autopilot/onboarding-state"
        self.call(self.root, save, {"state": {"draft_tier": "enterprise"}})
        for flag in ("quick_setup_completed", "v5_setup_completed"):
            self.call(self.root, save, {"state": {flag: "true"}}, 400)
            self.call(self.root, save, {"state": {flag: True}})
            status = self.call(self.root, "autopilot/status")
            draft = status["onboarding_state"]
            self.assertTrue(draft["quick_setup_completed"])
            self.assertTrue(status["can_start_scan"])
            self.assertFalse(draft.get("v5_setup_completed"))
            self.assertEqual(draft["draft_tier"], "enterprise")
        (self.root / "notes.py").write_text("x=1")
        self.call(self.root, "autopilot/scan-now", dict(self.body, compliance_tier="enterprise"))
        self.call(self.root, save, {"state": {"v5_setup_completed": False}})
        draft = self.call(self.root, "autopilot/status")["onboarding_state"]
        self.assertTrue(draft["v5_setup_completed"])
        self.assertNotIn("draft_tier", draft)

    def test_draft_choice_is_validated_and_does_not_apply_a_level(self):
        route = "autopilot/onboarding-state"
        for tier in ("shield", "builder", "enterprise", "emergency", "skip"):
            self.call(self.root, route, {"state": {"draft_tier": tier}})
            status = self.call(self.root, "autopilot/status")
            self.assertEqual(status["onboarding_state"]["draft_tier"], tier)
            self.assertIsNone(status["selected_compliance_mode"])
        for value in (None, [], True, "", "invalid"):
            self.call(self.root, route, {"state": {"draft_tier": value}}, 400)
        self.call(self.root, "compliance-mode", {"compliance_mode": "enterprise"})
        self.call(self.root, route, {"state": {"draft_tier": "shield"}})
        self.assertEqual(self.call(self.root, "autopilot/status")["selected_compliance_mode"], "enterprise")

    def test_all_explicit_choices_survive_new_studio(self):
        for tier in ("shield", "builder", "enterprise", "emergency", "skip"):
            with self.subTest(tier=tier):
                root = self.root / tier
                root.mkdir()
                (root / "entry.py").write_text("x=1")
                self.call(root, "autopilot/scan-now", dict(self.body, compliance_tier=tier))
                current = self.call(root, "compliance-mode")
                self.assertTrue(current["selected"])
                self.assertEqual(current["compliance_mode"], tier)
                self.assertFalse((root / ".git/hooks/pre-push").exists())

    def test_invalid_choice_cannot_become_a_saved_setup(self):
        for wrong in (None, False, "  ", "unknown", []):
            self.call(self.root, "autopilot/scan-now", dict(self.body, compliance_tier=wrong), 400)
        self.assertTrue(self.call(self.root, "autopilot/status")["can_start_scan"])
        self.call(self.root, "autopilot/scan-now", {"compliance_tier": "builder"}, 400)

    def test_omitted_choice_preserves_previous_level(self):
        self.call(self.root, "compliance-mode", {"compliance_mode": "enterprise"})
        self.call(self.root, "autopilot/scan-now", self.body)
        self.assertEqual(self.call(self.root, "compliance-mode")["compliance_mode"], "enterprise")

    def test_failed_scan_does_not_change_level(self):
        with patch.object(AutopilotOrganizer, "_scan", side_effect=OSError("fixture")):
            self.call(self.root, "autopilot/scan-now", dict(self.body, compliance_tier="enterprise"), 503)
        self.assertFalse(self.call(self.root, "compliance-mode")["selected"])

    def test_newer_selection_wins(self):
        scan = AutopilotOrganizer._scan
        def during(organizer):
            result = scan(organizer)
            self.call(self.root, "compliance-mode", {"compliance_mode": "emergency"})
            return result
        with patch.object(AutopilotOrganizer, "_scan", during):
            self.call(self.root, "autopilot/scan-now", dict(self.body, compliance_tier="builder"))
        self.assertEqual(self.call(self.root, "compliance-mode")["compliance_mode"], "emergency")

    def test_team_defaults_and_commercial_preference(self):
        for team, mode in (("solo", "shield"), ("startup", "builder"), ("enterprise", "enterprise")):
            root = self.root / team
            root.mkdir()
            self.call(root, "autopilot/scan-now", dict(self.body, scale=team, commercial_publishing=False))
            self.assertEqual(self.call(root, "compliance-mode")["compliance_mode"], mode)
            status = self.call(root, "autopilot/status")
            self.assertIsNone(status["selected_compliance_mode"])
            self.assertIs(status["service"]["onboarding_profile"]["commercial_publishing"], False)

    def test_commercial_preference_requires_boolean(self):
        for invalid in (None, "false", 1):
            self.call(self.root, "autopilot/scan-now", dict(self.body, commercial_publishing=invalid), 400)
            self.call(self.root, "autopilot/onboard-install", {"commercial_publishing": invalid}, 400)
        self.assertTrue(self.call(self.root, "autopilot/status")["can_start_scan"])

    def test_replacing_home_choice_remains_a_draft_until_scan(self):
        self.call(self.root, "compliance-mode", {"compliance_mode": "shield"})
        prior = self.call(self.root, "autopilot/status")
        revision = prior["level_revision"]
        self.assertEqual(revision, str(prior["onboarding_state"]["compliance_mode_updated_ns"]))
        state = {"draft_tier": "enterprise", "draft_tier_revision": revision,
                 "state_markets": ["CA"], "state_markets_revision": None, "commercial_publishing": False}
        self.call(self.root, "autopilot/onboarding-state", {"state": state})
        resumed = self.call(self.root, "autopilot/status")
        self.assertEqual(resumed["selected_compliance_mode"], "shield")
        self.assertEqual({k: resumed["onboarding_state"][k] for k in state}, state)
        self.call(self.root, "autopilot/scan-now", dict(self.body, compliance_tier="enterprise",
                                                       level_revision=revision))
        final = self.call(self.root, "autopilot/status")
        self.assertEqual(final["selected_compliance_mode"], "enterprise")
        self.assertNotEqual(final["level_revision"], revision)
        self.assertNotIn("draft_tier", final["onboarding_state"])
        self.assertNotIn("draft_tier_revision", final["onboarding_state"])

    def test_new_home_choice_prevents_stale_draft_install_and_scan(self):
        self.call(self.root, "compliance-mode", {"compliance_mode": "shield"})
        revision = self.call(self.root, "autopilot/status")["level_revision"]
        self.call(self.root, "compliance-mode", {"compliance_mode": "emergency"})
        stale = {"draft_tier": "skip", "draft_tier_revision": revision}
        choice = {"compliance_tier": "skip", "level_revision": revision}
        for route, payload in (("onboarding-state", {"state": stale}),
                               ("onboard-install", dict(choice, watch_scope="all_files")),
                               ("scan-now", dict(self.body, **choice))):
            with self.subTest(route=route):
                error = self.call(self.root, "autopilot/" + route, payload, 409)
                self.assertEqual(error["error"], "LEVEL_CHANGED")
        saved = self.call(self.root, "autopilot/status")
        self.assertEqual(saved["selected_compliance_mode"], "emergency")
        self.assertTrue(saved["can_start_scan"])
        self.assertNotIn("draft_tier", saved["onboarding_state"])

    def test_malformed_draft_fields_do_not_report_success(self):
        for state in ({"draft_tier_revision": "0"}, {"draft_tier": "shield", "draft_tier_revision": 1},
                      {"state_markets_revision": []}, {"commercial_publishing": "false"}):
            self.call(self.root, "autopilot/onboarding-state", {"state": state}, 400)
        for wrong in (None, False, [], " "):
            self.call(self.root, "autopilot/onboard-install", {"compliance_tier": wrong}, 400)
