"""Dedicated regression tests for v4 customer onboarding, Gate 2 fim_scope, starter policies, full-pack export, and secret redaction."""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.autopilot.background_status import observed
from apps.autopilot.binder_organizer import AutopilotOrganizer
from apps.command_center.server import CommandCenterStudio
from bootstrap.compliance_modes import evaluate_mode_aware_gate, workspace_selection
from bootstrap.project_installer import bootstrap_project
from bootstrap.publish_gate import evaluate_project_publish_readiness
from bootstrap.recon_lockfile_scanner import build_redacted_secret_exposures, extract_manifest_and_lockfile_licenses
from engine.integrity_ledger import PersistentWormLedgerFIM
from shields.redaction_primitives import SECRET_SCAN_REGEXES


def _hdr(studio: CommandCenterStudio) -> dict[str, str]:
    return {
        "Host": "localhost:8430",
        "Origin": studio.origin,
        "Sec-Fetch-Site": "same-origin",
        "X-CompliAhead-CSRF": studio.csrf_token,
        "Content-Type": "application/json",
    }


def _onboard_all_files(studio: CommandCenterStudio, *, regions: list[str] | None = None, commercial: bool = True) -> int:
    code, _, _ = studio.dispatch_request(
        "POST",
        "/api/autopilot/onboard-install",
        _hdr(studio),
        json.dumps({
            "scale": "startup",
            "surface": "code_agents",
            "regions": regions or ["us"],
            "watch_scope": "all_files",
            "selected_folders": [],
            "always_on": False,
            "cpu_mode": "balanced",
            "auto_stage_fixes": True,
            "commercial_publishing": commercial,
        }).encode("utf-8"),
    )
    return code


class TestCustomerOnboardingAndRealtimeAdmin(unittest.TestCase):
    def test_project_dirs_safe_and_rejects_traversal_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td).resolve()
            (ws / "src").mkdir()
            (ws / ".github").mkdir()
            (ws / ".secretdir").mkdir()
            (ws / "linkdir").symlink_to(ws / "src")
            studio = CommandCenterStudio(workspace_root=ws)
            code, _, raw = studio.dispatch_request("GET", "/api/autopilot/project-dirs", _hdr(studio))
            self.assertEqual(code, 200)
            dirs = json.loads(raw)["dirs"]
            self.assertIn("src", dirs)
            self.assertIn(".github", dirs)
            self.assertNotIn(".secretdir", dirs)
            self.assertNotIn("linkdir", dirs)
            c_bad, _, _ = studio.dispatch_request("GET", "/api/autopilot/project-dirs?prefix=../etc", _hdr(studio))
            self.assertEqual(c_bad, 400)
            c_dup, _, _ = studio.dispatch_request("GET", "/api/autopilot/project-dirs?prefix=src&prefix=src", _hdr(studio))
            self.assertEqual(c_dup, 400)

    def test_initialize_governance_fail_closed_and_non_git_graceful_skip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td).resolve()
            (ws / "src").mkdir()
            (ws / "src" / "main.py").write_text("import openai\n", encoding="utf-8")
            studio = CommandCenterStudio(workspace_root=ws)
            # Requires full-scope setup first
            c_pre, _, r_pre = studio.dispatch_request("POST", "/api/autopilot/initialize-governance", _hdr(studio), json.dumps({
                "compliance_tier": "builder",
                "accountable_human_name": "Ada",
                "accountable_human_email": "ada@example.test",
                "covenant_confirmation": "I ACCEPT",
            }).encode("utf-8"))
            self.assertEqual(c_pre, 409)
            self.assertEqual(json.loads(r_pre)["error"], "FULL_WORKSPACE_SCOPE_REQUIRED")

            self.assertEqual(_onboard_all_files(studio), 200)
            # Reject skip tier
            c_skip, _, _ = studio.dispatch_request("POST", "/api/autopilot/initialize-governance", _hdr(studio), json.dumps({
                "compliance_tier": "skip",
                "accountable_human_name": "Ada",
                "accountable_human_email": "ada@example.test",
                "covenant_confirmation": "I ACCEPT",
            }).encode("utf-8"))
            self.assertEqual(c_skip, 400)
            # Allowed even after STUDIO_FIRST_SCAN genesis checkpoint; gracefully skips hooks when .git missing
            c_ok, _, r_ok = studio.dispatch_request("POST", "/api/autopilot/initialize-governance", _hdr(studio), json.dumps({
                "compliance_tier": "builder",
                "accountable_human_name": "Ada",
                "accountable_human_email": "ada@example.test",
                "covenant_confirmation": "I ACCEPT",
                "install_git_hooks": True,
            }).encode("utf-8"))
            self.assertEqual(c_ok, 200, r_ok.decode("utf-8", errors="ignore"))
            body = json.loads(r_ok)
            self.assertEqual(body["fim_scope"], "governance_and_supply_chain")
            self.assertFalse(body["git_hooks_installed"])
            self.assertEqual(body["git_hooks_skipped_reason"], "NO_GIT_REPOSITORY")
            # Second call refused (already initialized)
            c_dup, _, _ = studio.dispatch_request("POST", "/api/autopilot/initialize-governance", _hdr(studio), json.dumps({
                "compliance_tier": "builder",
                "accountable_human_name": "Ada",
                "accountable_human_email": "ada@example.test",
                "covenant_confirmation": "I ACCEPT",
            }).encode("utf-8"))
            self.assertEqual(c_dup, 409)
            # Normal src edit passes Gate 2 without WORM drift
            (ws / "src" / "main.py").write_text("import openai\nprint('v2')\n", encoding="utf-8")
            gate = evaluate_project_publish_readiness(ws, command_line="git push")
            self.assertFalse(any("GATE_1_" in r for r in gate["blocking_reasons"]), gate["blocking_reasons"])
            self.assertFalse(any("GATE_2_" in r for r in gate["blocking_reasons"]), gate["blocking_reasons"])

    def test_starter_policy_non_overwriting_and_sidecar_support(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td).resolve()
            (ws / "src").mkdir()
            (ws / "src" / "app.py").write_text("import openai\n", encoding="utf-8")
            (ws / "media").mkdir()
            (ws / "media" / "clip.mp4").write_bytes(b"\x00\x00\x00\x18ftypmp42")
            studio = CommandCenterStudio(workspace_root=ws)
            c1, _, _ = studio.dispatch_request("POST", "/api/autopilot/create-starter-policy", _hdr(studio), json.dumps({
                "target_path": "PRIVACY.md", "confirm_create": True,
            }).encode("utf-8"))
            self.assertEqual(c1, 200)
            (ws / "PRIVACY.md").write_text("CUSTOM_CONTENT\n", encoding="utf-8")
            c2, _, r2 = studio.dispatch_request("POST", "/api/autopilot/create-starter-policy", _hdr(studio), json.dumps({
                "target_path": "PRIVACY.md", "confirm_create": True,
            }).encode("utf-8"))
            self.assertEqual(c2, 409)
            self.assertEqual(json.loads(r2)["error"], "FILE_ALREADY_EXISTS")
            self.assertEqual((ws / "PRIVACY.md").read_text(encoding="utf-8"), "CUSTOM_CONTENT\n")
            c3, _, _ = studio.dispatch_request("POST", "/api/autopilot/create-starter-policy", _hdr(studio), json.dumps({
                "target_path": "media/clip.mp4.c2pa.json", "confirm_create": True,
            }).encode("utf-8"))
            self.assertEqual(c3, 200)
            self.assertTrue((ws / "media" / "clip.mp4.c2pa.json").is_file())
            c_bad, _, _ = studio.dispatch_request("POST", "/api/autopilot/create-starter-policy", _hdr(studio), json.dumps({
                "target_path": "src/app.py", "confirm_create": True,
            }).encode("utf-8"))
            self.assertEqual(c_bad, 400)

    def test_full_pack_export_requires_confirmation_and_keeps_default_zip_private(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td).resolve()
            (ws / "src").mkdir()
            (ws / "src" / "app.py").write_text("import openai\n", encoding="utf-8")
            studio = CommandCenterStudio(workspace_root=ws)
            self.assertEqual(_onboard_all_files(studio, regions=["us"]), 200)
            # Default GET ZIP must stay privacy-safe (no WORM snapshot, no literal PRIVACY.md)
            c_get, _, raw_get = studio.dispatch_request("GET", "/api/autopilot/binder.zip", _hdr(studio))
            self.assertEqual(c_get, 200)
            with zipfile.ZipFile(io.BytesIO(raw_get)) as zf:
                self.assertNotIn("WORM_CHAIN_SNAPSHOT.json", zf.namelist())
                for name in zf.namelist():
                    self.assertNotIn(b"PRIVACY.md", zf.read(name))
            # POST without confirm_path_disclosure rejected
            c_no, _, _ = studio.dispatch_request("POST", "/api/auditor/export-full-pack", _hdr(studio), json.dumps({}).encode("utf-8"))
            self.assertEqual(c_no, 400)
            # POST with confirmation includes WORM_CHAIN_SNAPSHOT.json
            c_fp, _, raw_fp = studio.dispatch_request(
                "POST", "/api/auditor/export-full-pack", _hdr(studio),
                json.dumps({"confirm_path_disclosure": True}).encode("utf-8"),
            )
            self.assertEqual(c_fp, 200)
            with zipfile.ZipFile(io.BytesIO(raw_fp)) as zf:
                self.assertIn("WORM_CHAIN_SNAPSHOT.json", zf.namelist())

    def test_placeholder_secret_filter_and_redacted_digest_and_lockfile_licenses(self) -> None:
        fake_real = "sk-proj-" + ("K" * 32)
        env_hits = build_redacted_secret_exposures(
            ".env.example", f"OPENAI_API_KEY={fake_real}\n", SECRET_SCAN_REGEXES
        )
        self.assertEqual(env_hits, [])
        src_hits = build_redacted_secret_exposures(
            "src/cfg.py", f"# c\nKEY = '{fake_real}'\n", SECRET_SCAN_REGEXES
        )
        self.assertEqual(len(src_hits), 1)
        self.assertEqual(src_hits[0]["line"], 2)
        self.assertEqual(len(src_hits[0]["digest_6"]), 6)
        self.assertNotIn(fake_real, json.dumps(src_hits))
        lics = extract_manifest_and_lockfile_licenses(
            "package-lock.json",
            json.dumps({"packages": {"node_modules/x": {"license": "MIT"}, "node_modules/y": {"license": "AGPL-3.0"}}}),
        )
        self.assertIn("MIT", lics)
        self.assertIn("AGPL-3.0", lics)

    def test_git_hook_tamper_caught_under_scoped_fim(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td).resolve()
            subprocess.run(["git", "init", "-b", "main", str(ws)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(ws), "config", "user.name", "T"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(ws), "config", "user.email", "t@example.test"], check=True, capture_output=True)
            (ws / "src").mkdir()
            (ws / "src" / "a.py").write_text("print(1)\n", encoding="utf-8")
            (ws / ".github" / "workflows").mkdir(parents=True)
            (ws / ".github" / "workflows" / "ci.yml").write_text("name: ci\n", encoding="utf-8")
            studio = CommandCenterStudio(workspace_root=ws)
            self.assertEqual(_onboard_all_files(studio), 200)
            c_init, _, _ = studio.dispatch_request("POST", "/api/autopilot/initialize-governance", _hdr(studio), json.dumps({
                "compliance_tier": "builder",
                "accountable_human_name": "T",
                "accountable_human_email": "t@example.test",
                "covenant_confirmation": "I ACCEPT",
                "install_git_hooks": True,
            }).encode("utf-8"))
            self.assertEqual(c_init, 200)
            # Tamper .git/hooks/pre-commit -> caught by Gate 2
            hook = ws / ".git" / "hooks" / "pre-commit"
            orig = hook.read_bytes()
            hook.write_bytes(b"#!/bin/sh\nexit 0\n")
            g1 = evaluate_project_publish_readiness(ws, command_line="git push")
            self.assertTrue(any("GIT_HOOK_DIGEST_MISMATCH:pre-commit" in r for r in g1["blocking_reasons"]), g1["blocking_reasons"])
            hook.write_bytes(orig)
            # Tamper .github/workflows/ci.yml -> caught by Gate 2
            ci = ws / ".github" / "workflows" / "ci.yml"
            ci_orig = ci.read_text(encoding="utf-8")
            ci.write_text(ci_orig + "# modified\n", encoding="utf-8")
            g2 = evaluate_project_publish_readiness(ws, command_line="git push")
            self.assertTrue(any("GATE_2_" in r for r in g2["blocking_reasons"]), g2["blocking_reasons"])
            ci.write_text(ci_orig, encoding="utf-8")
            # Normal source edit -> NOT blocked by Gate 2
            (ws / "src" / "a.py").write_text("print(2)\n", encoding="utf-8")
            g3 = evaluate_project_publish_readiness(ws, command_line="git push")
            self.assertFalse(any("GATE_2_" in r for r in g3["blocking_reasons"]), g3["blocking_reasons"])

    def test_os_layer_worm_notify_alerts_returned_by_compliance_mode_get(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td).resolve()
            (ws / "src").mkdir()
            (ws / "src" / "app.py").write_text("import openai\n", encoding="utf-8")
            (ws / "media").mkdir()
            (ws / "media" / "clip.mp4").write_bytes(b"\x00\x00\x00\x18ftypmp42")
            bootstrap_project(ws, answers_override={
                "project_mode": "BROWNFIELD", "actor_role": "deployer", "compliance_tier": "shield",
                "regulatory_tracks": ["iso_42001_42005_42006"], "regional_industry_packs": ["general_software"],
                "publishing_surfaces": ["git_push"], "commercial_publishing": True,
                "core_values_mode": "statutory_floor_only", "covenant_confirmation": "I ACCEPT",
            })
            res = evaluate_mode_aware_gate(ws, command_line="git push", override_mode="skip", log_worm=True)
            self.assertTrue(res["worm_event_logged"])
            studio = CommandCenterStudio(workspace_root=ws)
            code, _, raw = studio.dispatch_request("GET", "/api/compliance-mode", _hdr(studio))
            self.assertEqual(code, 200)
            body = json.loads(raw)
            self.assertFalse(body["audit_ready_realtime"])
            self.assertGreaterEqual(len(body["active_notifications"]), 1)
            self.assertTrue(body["active_notifications"][0]["rule_ids"])
            self.assertGreater(body["active_notifications"][0]["ts_epoch"], 0)

    def test_stepup_downgrade_ticket_forged_cross_tier_and_upgrade_clear(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # 1) Builder workspace rejects forged ticket and shield->skip ticket
            ws_b = Path(td) / "b"
            ws_b.mkdir()
            (ws_b / "src").mkdir()
            (ws_b / "src" / "a.py").write_text("print(1)\n", encoding="utf-8")
            bootstrap_project(ws_b, answers_override={
                "project_mode": "BROWNFIELD", "actor_role": "deployer", "compliance_tier": "builder",
                "regulatory_tracks": ["iso_42001_42005_42006"], "regional_industry_packs": ["general_software"],
                "publishing_surfaces": ["git_push"], "commercial_publishing": True,
                "core_values_mode": "statutory_floor_only", "covenant_confirmation": "I ACCEPT",
            })
            draft_p = ws_b / ".nomos42_data" / "autopilot" / "onboarding_state.json"
            draft_p.parent.mkdir(parents=True, exist_ok=True)
            draft_p.write_text(json.dumps({
                "compliance_mode": "skip",
                "compliance_mode_selected": True,
                "compliance_mode_downgrade_ticket": "TKT-FORGED",
            }), encoding="utf-8")
            self.assertEqual(workspace_selection(ws_b)["compliance_mode"], "builder")

            lb = PersistentWormLedgerFIM(ws_b)
            wrong_hash = hashlib.sha256(b"tier_downgrade:shield->skip").hexdigest()
            t_wrong = lb.spool_stepup_ticket("TIER_DOWNGRADE", wrong_hash, "tier_downgrade")
            time.sleep(1.6)
            lb.approve_stepup_ticket(t_wrong, "tier_downgrade", dwell_ms=1700.0)
            sb = CommandCenterStudio(workspace_root=ws_b)
            c_cross, _, _ = sb.dispatch_request("POST", "/api/compliance-mode", _hdr(sb), json.dumps({
                "compliance_mode": "skip", "stepup_ticket_id": t_wrong,
            }).encode("utf-8"))
            self.assertEqual(c_cross, 403)
            self.assertEqual(workspace_selection(ws_b)["compliance_mode"], "builder")

            # 2) Shield workspace accepts real ticket, still blocks secret in pre-commit, clears on upgrade
            ws_s = Path(td) / "s"
            ws_s.mkdir()
            (ws_s / "src").mkdir()
            (ws_s / "src" / "a.py").write_text("print(1)\n", encoding="utf-8")
            bootstrap_project(ws_s, answers_override={
                "project_mode": "BROWNFIELD", "actor_role": "deployer", "compliance_tier": "shield",
                "regulatory_tracks": ["iso_42001_42005_42006"], "regional_industry_packs": ["general_software"],
                "publishing_surfaces": ["git_push"], "commercial_publishing": True,
                "core_values_mode": "statutory_floor_only", "covenant_confirmation": "I ACCEPT",
            })
            ls = PersistentWormLedgerFIM(ws_s)
            ok_hash = hashlib.sha256(b"tier_downgrade:shield->skip").hexdigest()
            t_ok = ls.spool_stepup_ticket("TIER_DOWNGRADE", ok_hash, "tier_downgrade")
            time.sleep(1.6)
            ls.approve_stepup_ticket(t_ok, "tier_downgrade", dwell_ms=1700.0)
            ss = CommandCenterStudio(workspace_root=ws_s)
            c_ok, _, _ = ss.dispatch_request("POST", "/api/compliance-mode", _hdr(ss), json.dumps({
                "compliance_mode": "skip", "stepup_ticket_id": t_ok,
            }).encode("utf-8"))
            self.assertEqual(c_ok, 200)
            self.assertEqual(workspace_selection(ws_s)["compliance_mode"], "skip")

            # Hardcoded secret STILL blocks pre-commit even in skip mode
            (ws_s / "src" / "leak.py").write_text("API_KEY = 'sk-" + ("X" * 32) + "'\n", encoding="utf-8")
            pc = subprocess.run(
                [sys.executable, "-I", "-B", str(Path(__file__).resolve().parents[1] / "bootstrap" / "publish_gate.py"),
                 "--project-root", str(ws_s), "--git-hook", "pre-commit"],
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(pc.returncode, 2, pc.stdout + pc.stderr)

            # Upgrading back clears compliance_mode_downgrade_ticket
            c_up, _, _ = ss.dispatch_request("POST", "/api/compliance-mode", _hdr(ss), json.dumps({
                "compliance_mode": "builder",
            }).encode("utf-8"))
            self.assertEqual(c_up, 200)
            saved_draft = json.loads((ws_s / ".nomos42_data" / "autopilot" / "onboarding_state.json").read_text())
            self.assertEqual(saved_draft.get("compliance_mode_downgrade_ticket"), "")

    def test_new_post_routes_enforce_csrf_and_origin(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td).resolve()
            studio = CommandCenterStudio(workspace_root=ws)
            for route in (
                "/api/autopilot/initialize-governance",
                "/api/autopilot/create-starter-policy",
                "/api/auditor/export-full-pack",
            ):
                bad_csrf = {"Host": "localhost:8430", "Origin": studio.origin, "Sec-Fetch-Site": "same-origin",
                            "X-CompliAhead-CSRF": "wrong", "Content-Type": "application/json"}
                c1, _, _ = studio.dispatch_request("POST", route, bad_csrf, b"{}")
                self.assertEqual(c1, 403, f"Expected 403 on bad CSRF for {route}")
                bad_orig = {**_hdr(studio), "Origin": "https://evil.example"}
                c2, _, _ = studio.dispatch_request("POST", route, bad_orig, b"{}")
                self.assertEqual(c2, 403, f"Expected 403 on bad Origin for {route}")

    def test_init_governance_authority_pin_symlink_git_worktree_rollback_and_backup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # 1) Authority pin present -> 409 AUTHORITY_ENROLLED_CLI_SEAL_REQUIRED
            ws_pin = td_p / "pin"
            ws_pin.mkdir()
            (ws_pin / "src").mkdir()
            (ws_pin / "src" / "a.py").write_text("print(1)\n", encoding="utf-8")
            s_pin = CommandCenterStudio(workspace_root=ws_pin)
            self.assertEqual(_onboard_all_files(s_pin), 200)
            pin_file = ws_pin / ".nomos42_data" / "anchors" / "fim_authority_pub.json"
            pin_file.parent.mkdir(parents=True, exist_ok=True)
            pin_file.write_text('{"alg":"ES256"}\n', encoding="utf-8")
            cp, _, rp = s_pin.dispatch_request("POST", "/api/autopilot/initialize-governance", _hdr(s_pin), json.dumps({
                "compliance_tier": "builder", "accountable_human_name": "A", "accountable_human_email": "a@example.test",
                "covenant_confirmation": "I ACCEPT",
            }).encode("utf-8"))
            self.assertEqual(cp, 409)
            self.assertEqual(json.loads(rp)["error"], "AUTHORITY_ENROLLED_CLI_SEAL_REQUIRED")

            # 2) Symlinked .git -> 409 SYMLINK_GIT_DIR_FORBIDDEN
            ws_sym = td_p / "sym"
            ws_sym.mkdir()
            (ws_sym / "src").mkdir()
            (ws_sym / "src" / "a.py").write_text("print(1)\n", encoding="utf-8")
            (ws_sym / ".git").symlink_to(td_p / "elsewhere")
            s_sym = CommandCenterStudio(workspace_root=ws_sym)
            self.assertEqual(_onboard_all_files(s_sym), 200)
            cs, _, rs = s_sym.dispatch_request("POST", "/api/autopilot/initialize-governance", _hdr(s_sym), json.dumps({
                "compliance_tier": "builder", "accountable_human_name": "A", "accountable_human_email": "a@example.test",
                "covenant_confirmation": "I ACCEPT", "install_git_hooks": True,
            }).encode("utf-8"))
            self.assertEqual(cs, 409)
            self.assertEqual(json.loads(rs)["error"], "SYMLINK_GIT_DIR_FORBIDDEN")

            # 3) Git worktree (.git regular file) -> 200 GIT_WORKTREE_SKIPPED
            ws_wt = td_p / "wt"
            ws_wt.mkdir()
            (ws_wt / "src").mkdir()
            (ws_wt / "src" / "a.py").write_text("print(1)\n", encoding="utf-8")
            (ws_wt / ".git").write_text("gitdir: /tmp/fake-wt\n", encoding="utf-8")
            s_wt = CommandCenterStudio(workspace_root=ws_wt)
            self.assertEqual(_onboard_all_files(s_wt), 200)
            cw, _, rw = s_wt.dispatch_request("POST", "/api/autopilot/initialize-governance", _hdr(s_wt), json.dumps({
                "compliance_tier": "builder", "accountable_human_name": "A", "accountable_human_email": "a@example.test",
                "covenant_confirmation": "I ACCEPT", "install_git_hooks": True,
            }).encode("utf-8"))
            self.assertEqual(cw, 200)
            self.assertEqual(json.loads(rw)["git_hooks_skipped_reason"], "GIT_WORKTREE_SKIPPED")

            # 4) Existing hooks and previous backups must survive. A failed clean install rolls back.
            ws_rb = td_p / "rb"
            ws_rb.mkdir()
            subprocess.run(["git", "init", "-b", "main", str(ws_rb)], check=True, capture_output=True)
            (ws_rb / "src").mkdir()
            (ws_rb / "src" / "a.py").write_text("print(1)\n", encoding="utf-8")
            (ws_rb / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh\necho orig\n", encoding="utf-8")
            s_rb = CommandCenterStudio(workspace_root=ws_rb)
            self.assertEqual(_onboard_all_files(s_rb), 200)
            def initialize(hooks=True):
                return s_rb.dispatch_request("POST", "/api/autopilot/initialize-governance", _hdr(s_rb), json.dumps({
                    "compliance_tier": "builder", "accountable_human_name": "A", "accountable_human_email": "a@example.test",
                    "covenant_confirmation": "I ACCEPT", "install_git_hooks": hooks,
                }).encode("utf-8"))
            folder = ws_rb / ".git" / "hooks"
            existing = folder / "pre-commit"
            original = existing.read_bytes()
            backup = folder / "pre-commit.compliahead.bak"
            backup.write_bytes(b"prior backup")
            for malformed in ("false", 1, None):
                self.assertEqual(initialize(malformed)[0], 400)
            cr, _, response = initialize()
            self.assertEqual((cr, json.loads(response)["error"]), (409, "GIT_HOOK_EXISTS"))
            self.assertEqual(existing.read_bytes(), original)
            self.assertFalse((folder / "pre-push").exists())
            existing.rename(folder / "pre-push")
            self.assertEqual(initialize()[0], 409)
            self.assertFalse(existing.exists())
            self.assertEqual((folder / "pre-push").read_bytes(), original)
            (folder / "pre-push").unlink()
            subprocess.run(["git", "-C", str(ws_rb), "config", "core.hooksPath", "custom-hooks"], check=True)
            cr, _, response = initialize()
            self.assertEqual((cr, json.loads(response)["error"]), (409, "GIT_HOOKS_PATH_OVERRIDE"))
            self.assertFalse(existing.exists())
            subprocess.run(["git", "-C", str(ws_rb), "config", "--unset", "core.hooksPath"], check=True)
            with mock.patch("apps.command_center.onboarding_bootstrap_bridge.PersistentWormLedgerFIM.create_checkpoint", side_effect=RuntimeError("boom")):
                self.assertEqual(initialize()[0], 500)
            self.assertFalse(existing.exists())
            self.assertFalse((folder / "pre-push").exists())
            self.assertFalse((ws_rb / "governance" / "AIMS_AND_GDPR_CHARTER.json").exists())
            self.assertFalse((ws_rb / "governance" / "HUMAN_AI_COMPLIANCE_COVENANT.json").exists())
            self.assertFalse((ws_rb / "governance" / "CORE_VALUES.md").exists())
            self.assertEqual(initialize()[0], 200)
            self.assertEqual(backup.read_bytes(), b"prior backup")

            # 5) Symlinked PRIVACY.md target refused on create-starter-policy
            ws_sl = td_p / "sl"
            ws_sl.mkdir()
            (ws_sl / "PRIVACY.md").symlink_to(td_p / "target.md")
            s_sl = CommandCenterStudio(workspace_root=ws_sl)
            c_sl, _, _ = s_sl.dispatch_request("POST", "/api/autopilot/create-starter-policy", _hdr(s_sl), json.dumps({
                "target_path": "PRIVACY.md", "confirm_create": True,
            }).encode("utf-8"))
            self.assertEqual(c_sl, 409)

    def test_gate2_catches_git_config_hookspath_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td).resolve()
            subprocess.run(["git", "init", "-b", "main", str(ws)], check=True, capture_output=True)
            (ws / "src").mkdir()
            (ws / "src" / "a.py").write_text("print(1)\n", encoding="utf-8")
            studio = CommandCenterStudio(workspace_root=ws)
            self.assertEqual(_onboard_all_files(studio), 200)
            self.assertEqual(studio.dispatch_request("POST", "/api/autopilot/initialize-governance", _hdr(studio), json.dumps({
                "compliance_tier": "builder", "accountable_human_name": "A", "accountable_human_email": "a@example.test",
                "covenant_confirmation": "I ACCEPT", "install_git_hooks": True,
            }).encode("utf-8"))[0], 200)
            cfg = ws / ".git" / "config"
            cfg.write_text(cfg.read_text(encoding="utf-8") + "\n[core]\n\thooksPath = /tmp/evil\n", encoding="utf-8")
            gate = evaluate_project_publish_readiness(ws, command_line="git push")
            self.assertTrue(any("GIT_CONFIG_HOOKSPATH_OVERRIDE" in r for r in gate["blocking_reasons"]), gate["blocking_reasons"])

    def test_project_dirs_windows_fallback_unicode_spaces_and_200_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td).resolve()
            for i in range(205):
                (ws / f"dir_{i:03d}").mkdir()
            (ws / "My Project").mkdir()
            (ws / "café").mkdir()
            studio = CommandCenterStudio(workspace_root=ws)
            code, _, raw = studio.dispatch_request("GET", "/api/autopilot/project-dirs", _hdr(studio))
            self.assertEqual(code, 200)
            data = json.loads(raw)
            self.assertEqual(len(data["dirs"]), 200)
            self.assertTrue(data["truncated"])
            # Windows fallback path: verify os.scandir receives a path object/str, never an int fd
            from apps.command_center import onboarding_bootstrap_bridge as br
            real_scandir = os.scandir
            seen_types: list[type] = []
            def spy_scandir(arg):
                seen_types.append(type(arg))
                return real_scandir(arg)
            with mock.patch.object(br, "_POSIX_SCANDIR_FD", False), mock.patch("os.scandir", side_effect=spy_scandir):
                wdata = br.list_project_directories(ws)
            self.assertTrue(wdata["truncated"])
            self.assertTrue(seen_types and all(t is not int for t in seen_types), seen_types)
            ws_u = Path(td) / "u"
            ws_u.mkdir()
            (ws_u / "My Project").mkdir()
            (ws_u / "café").mkdir()
            with mock.patch.object(br, "_POSIX_SCANDIR_FD", False):
                udata = br.list_project_directories(ws_u)
            self.assertEqual(sorted(udata["dirs"]), ["My Project", "café"])

    def test_external_autopilot_daemon_subprocess_observed_live(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td).resolve()
            (ws / "src").mkdir()
            (ws / "src" / "app.py").write_text("print('v1')\n", encoding="utf-8")
            studio = CommandCenterStudio(workspace_root=ws)
            self.assertEqual(_onboard_all_files(studio), 200)
            env = dict(os.environ)
            env["COMPLIAHEAD_DISABLE_OS_REGISTER"] = "1"
            env["COMPLIAHEAD_AUTOPILOT_POLL_SECONDS"] = "0.5"
            repo_root = str(Path(__file__).resolve().parents[1])
            script = (
                f"import sys; sys.path.insert(0, {repo_root!r}); "
                "from apps.autopilot.os_service import cli_run_autopilot; "
                f"raise SystemExit(cli_run_autopilot(['daemon', '--workspace', {str(ws)!r}, '--cpu-mode', 'balanced', '--watch-scope', 'all_files']))"
            )
            proc = subprocess.Popen(
                [sys.executable, "-I", "-B", "-c", script],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
            )
            try:
                if os.name == "posix":
                    deadline = time.time() + 12.0
                    state = ""
                    while time.time() < deadline:
                        state = observed(ws)
                        if state == "running":
                            break
                        time.sleep(0.25)
                    self.assertEqual(state, "running", f"Expected external daemon running, got {state!r}")
                    before = AutopilotOrganizer.from_saved_state(ws).cached_summary().get("last_organized_epoch", 0)
                else:
                    self.assertEqual(observed(ws), "unobserved")
                    deadline = time.time() + 12.0
                    before = 0
                    while time.time() < deadline:
                        before = AutopilotOrganizer.from_saved_state(ws).cached_summary().get("last_organized_epoch", 0)
                        if before:
                            break
                        time.sleep(0.25)
                    self.assertGreater(before, 0, "Expected external daemon initial scan on non-POSIX")
                time.sleep(1.1)
                (ws / "src" / "app.py").write_text("import openai\nprint('v2')\n", encoding="utf-8")
                deadline2 = time.time() + 8.0
                after = before
                while time.time() < deadline2:
                    after = AutopilotOrganizer.from_saved_state(ws).cached_summary().get("last_organized_epoch", 0)
                    if after and after != before:
                        break
                    time.sleep(0.25)
                self.assertGreater(after, before)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)
                for s in (proc.stdout, proc.stderr):
                    if s is not None:
                        s.close()


if __name__ == "__main__":
    unittest.main()
