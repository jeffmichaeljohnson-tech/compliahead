#!/opt/homebrew/bin/python3 -I
"""
Behavioral Verification Suite for Phase 4 — Pillar 1 (`bootstrap/`):
1. Greenfield & Brownfield repository reconnaissance (`scan_target_project`, `has_media_provenance`)
2. 6-Phase Novice Discovery Questionnaire + ALL CAPS Accessibility Neutrality + HMAC Covenant (`questionnaire_wizard`)
3. Universal Project Bootstrapper + Global Skill Bundle (`project_installer`)
4. Unfailing Multi-Vector 7-Gate Publishing Blocker (`publish_gate` + `.git/hooks/pre-push` + `--hook-stdin`)
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bootstrap import (
    QUESTIONNAIRE_PHASES,
    bootstrap_project,
    build_antigravity_ask_questions,
    build_global_skill_bundle,
    detect_publishing_command,
    evaluate_project_publish_readiness,
    run_cli_questionnaire,
    scan_target_project,
    sign_human_ai_covenant,
    verify_human_ai_covenant,
)
from engine.integrity_ledger import PersistentWormLedgerFIM, derive_fim_hmac_key
from readiness.verifier import ast_anti_stub_violations


class TestPhase4BootstrapAndPublishGate(unittest.TestCase):
    def test_01_ast_anti_stub_cleanliness_on_bootstrap_modules(self) -> None:
        for mod_name in ("repo_recon.py", "questionnaire_wizard.py", "publish_gate.py", "project_installer.py"):
            violations = ast_anti_stub_violations(ROOT / "bootstrap" / mod_name)
            self.assertEqual(violations, [], f"AST anti-stub violations in {mod_name}: {violations}")

    def test_02_greenfield_and_brownfield_reconnaissance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gf = Path(tmp) / "greenfield_app"
            gf.mkdir()
            recon_gf = scan_target_project(gf)
            self.assertEqual(recon_gf["project_mode"], "GREENFIELD")
            self.assertEqual(recon_gf["source_file_count"], 0)

            bf = Path(tmp) / "brownfield_app"
            (bf / "src").mkdir(parents=True)
            (bf / "public").mkdir(parents=True)
            (bf / "src" / "agent.py").write_text("import openai\nuser_email = 'alice@example.com'\n", encoding="utf-8")
            (bf / "src" / "rag.py").write_text("import chromadb\n", encoding="utf-8")
            (bf / "package.json").write_text(json.dumps({"name": "demo", "license": "MIT"}), encoding="utf-8")
            (bf / "vercel.json").write_text("{}", encoding="utf-8")
            (bf / "public" / "hero.mp4").write_bytes(b"\x00\x00\x00\x18ftypmp42synthetic")

            recon_bf = scan_target_project(bf)
            self.assertEqual(recon_bf["project_mode"], "BROWNFIELD")
            self.assertIn("openai", recon_bf["detected_ai_sdks"])
            self.assertIn("chromadb", recon_bf["detected_vector_dbs"])
            self.assertIn("public/hero.mp4", recon_bf["unsigned_synthetic_media"])
            self.assertIn("PRIVACY.md", recon_bf["missing_legal_policies"])
            self.assertIn("TERMS.md", recon_bf["missing_legal_policies"])

    def test_03_six_phase_questionnaire_all_caps_neutrality_and_covenant_hmac(self) -> None:
        self.assertEqual(len(QUESTIONNAIRE_PHASES), 6)
        ui_qs = build_antigravity_ask_questions({"project_mode": "BROWNFIELD", "synthetic_media_files": ["a.mp4"]})
        self.assertGreaterEqual(len(ui_qs), 6)
        self.assertTrue(all(q["options"][0].startswith("(Recommended)") for q in ui_qs))

        # ALL CAPS accessibility input must enforce inferred_anger_or_yelling = False and tone_penalty = 0.0
        q_res = run_cli_questionnaire(
            {"project_mode": "BROWNFIELD"},
            answers_override={
                "actor_role": "DEPLOYER",
                "compliance_tier": "ENTERPRISE",
                "covenant_confirmation": "I ACCEPT THE 95/5 COVENANT",
            },
        )
        self.assertEqual(q_res["compliance_tier"], "enterprise")
        self.assertFalse(q_res["accessibility_neutrality"]["inferred_anger_or_yelling"])
        self.assertTrue(q_res["accessibility_neutrality"]["all_caps_input_detected"])
        self.assertEqual(q_res["accessibility_neutrality"]["tone_penalty"], 0.0)

        key = b"k" * 32
        cov = sign_human_ai_covenant(q_res, hmac_key=key)
        ok, msg = verify_human_ai_covenant(cov, hmac_key=key)
        self.assertTrue(ok, msg)

        tampered = dict(cov)
        tampered["compliance_tier"] = "starter"
        ok_bad, msg_bad = verify_human_ai_covenant(tampered, hmac_key=key)
        self.assertFalse(ok_bad)
        self.assertIn("MISMATCH", msg_bad)

    def test_04_publishing_command_detection_across_ecosystems(self) -> None:
        for cmd in (
            "git push origin main",
            "gh release create v1.0.0",
            "vercel --prod",
            "netlify deploy --prod",
            "npm publish --access public",
            "twine upload dist/*",
            "wrangler deploy",
            "supabase db push",
            "docker push org/app:latest",
        ):
            is_pub, surface = detect_publishing_command(cmd)
            self.assertTrue(is_pub, f"Failed to detect publishing command: {cmd}")
            self.assertTrue(bool(surface))

        is_benign, _ = detect_publishing_command("pytest -q && git status")
        self.assertFalse(is_benign)

        # Adversarial bypass vectors: subshells, $(), backticks, pnpm dlx, bun publish, gh release upload, git -C
        for adv_cmd in (
            "(git push origin main)",
            "echo $(npm publish)",
            "echo `gh release upload v1.0.0 dist.tgz`",
            "pnpm dlx vercel --prod",
            "bun publish",
            "git -C /tmp/worktree push origin main",
        ):
            adv_pub, adv_surf = detect_publishing_command(adv_cmd)
            self.assertTrue(adv_pub, f"Missed adversarial publishing vector: {adv_cmd}")
            self.assertTrue(bool(adv_surf))

    def test_05_end_to_end_bootstrap_blocks_noncompliant_push_then_allows_when_remediated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "saas_repo"
            (proj / "src").mkdir(parents=True)
            (proj / "public").mkdir(parents=True)
            # Non-compliant initial state: OpenAI SDK + unsigned synthetic video + missing PRIVACY/TERMS
            (proj / "src" / "main.py").write_text("import openai\ndef run(email: str): return email\n", encoding="utf-8")
            (proj / "src" / "helper.py").write_text("x = 1\n", encoding="utf-8")
            (proj / "public" / "promo.mp4").write_bytes(b"\x00\x00\x00\x18ftypmp42rawvideo")

            boot = bootstrap_project(
                proj,
                answers_override={
                    "compliance_tier": "enterprise",
                    "brand_trademark_clearance_verified": False,
                    "covenant_confirmation": "I ACCEPT THE 95/5 COVENANT",
                },
            )
            self.assertEqual(boot["status"], "BOOTSTRAPPED")
            self.assertFalse(boot["initial_publish_readiness"]["allowed"])

            # Verify .git/hooks/pre-push is an executable regular file (0 symlinks) and blocks non-compliant push
            pre_push = proj / ".git" / "hooks" / "pre-push"
            st = os.lstat(pre_push)
            self.assertTrue(stat.S_ISREG(st.st_mode))
            self.assertFalse(stat.S_ISLNK(st.st_mode))

            if os.name != "nt":
                proc_block = subprocess.run([str(pre_push)], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, check=False)
                self.assertEqual(proc_block.returncode, 2)
                blocked_json = json.loads(proc_block.stderr)
                self.assertFalse(blocked_json["allowed"])
                reasons_joined = " ".join(blocked_json["blocking_reasons"])
                self.assertIn("GATE_4_UNSIGNED_SYNTHETIC_MEDIA", reasons_joined)
                self.assertIn("GATE_5_LEGAL_POLICY_DESYNC", reasons_joined)
                self.assertIn("GATE_6_TRADEMARK_CLEARANCE_MISSING", reasons_joined)

            # Also verify Antigravity PreToolUse --hook-stdin denies `vercel --prod`
            hook_in = json.dumps({"conversationId": "c1", "toolCall": {"name": "run_command", "args": {"CommandLine": "vercel --prod"}}})
            proc_hook = subprocess.run(
                [sys.executable, "-I", str(ROOT / "bootstrap" / "publish_gate.py"), "--project-root", str(proj), "--hook-stdin"],
                input=hook_in,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(proc_hook.returncode, 0)
            self.assertEqual(json.loads(proc_hook.stdout)["decision"], "deny")

            # Remediate all findings: sign C2PA companion manifest, add PRIVACY.md & TERMS.md, add trademark clearance, and seal WORM checkpoint
            (proj / "public" / "promo.mp4.c2pa.json").write_text(
                json.dumps({"c2pa_version": "2.1", "claim_generator": "Nomos-42", "digitalSourceType": "trainedAlgorithmicMedia"}),
                encoding="utf-8",
            )
            (proj / "PRIVACY.md").write_text(
                "# Privacy Policy\nPersonal data and user email inputs are processed using OpenAI with GDPR retention and erasure rights.\n",
                encoding="utf-8",
            )
            (proj / "TERMS.md").write_text(
                "# Terms of Service\nThis service uses artificial intelligence (OpenAI) automated outputs under human oversight.\n",
                encoding="utf-8",
            )
            (proj / "governance" / "BRAND_TRADEMARK_CLEARANCE.json").write_text(
                json.dumps({"status": "CLEARED", "cleared": True}),
                encoding="utf-8",
            )
            PersistentWormLedgerFIM(proj).create_checkpoint(event_type="REMEDIATION_SEALED")

            ready_after = evaluate_project_publish_readiness(proj, command_line="git push origin main")
            self.assertTrue(ready_after["allowed"], f"Expected allowed=True, got: {ready_after}")
            self.assertEqual(ready_after["readiness_score_pct"], 100.0)

            if os.name != "nt":
                proc_allow = subprocess.run([str(pre_push)], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, check=False)
                self.assertEqual(proc_allow.returncode, 0)

    def test_06_global_skill_bundle_generation_and_launcher(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = build_global_skill_bundle(tmp)
            skill_md = Path(bundle["skill_md"])
            launcher = Path(bundle["launcher_script"])
            self.assertTrue(skill_md.is_file())
            self.assertTrue(launcher.is_file())

            target_proj = Path(tmp) / "fresh_repo"
            target_proj.mkdir()
            proc = subprocess.run(
                [sys.executable, "-I", str(launcher), "--target-dir", str(target_proj), "--emit-questions"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=60,
                check=True,
            )
            parsed = json.loads(proc.stdout)
            self.assertEqual(parsed["recon"]["project_mode"], "GREENFIELD")
            self.assertGreaterEqual(len(parsed["questions"]), 6)

    def test_07_adversarial_hook_stdin_fail_closed_shlex_quoting_and_strict_c2pa(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Workspace directory with spaces & quotes must bootstrap safely via shlex.quote
            tricky_dir = Path(tmp) / "client's app (v2)"
            (tricky_dir / "public").mkdir(parents=True)
            # Raw ASCII "c2pa" inside binary without JUMBF UUID must NOT spoof provenance!
            spoof_mp4 = tricky_dir / "public" / "spoof.mp4"
            spoof_mp4.write_bytes(b"\x00\x00\x00\x18ftypmp42_fake_c2pa_string_only")
            from bootstrap.repo_recon import has_media_provenance

            self.assertFalse(has_media_provenance(spoof_mp4))

            # Authentic JUMBF box + C2PA UUID passes provenance check
            valid_jumbf = tricky_dir / "public" / "signed.mp4"
            valid_jumbf.write_bytes(b"\x00\x00\x00\x20jumb" + bytes.fromhex("d8fec3d61b0e483c92975828877ec481"))
            self.assertTrue(has_media_provenance(valid_jumbf))

            boot = bootstrap_project(
                tricky_dir,
                answers_override={"compliance_tier": "starter", "covenant_confirmation": "I ACCEPT THE 95/5 COVENANT"},
            )
            self.assertEqual(boot["status"], "BOOTSTRAPPED")

            # Malformed JSON on --hook-stdin MUST fail closed (exit code 2), never exit 0!
            proc_bad_json = subprocess.run(
                [sys.executable, "-I", str(ROOT / "bootstrap" / "publish_gate.py"), "--project-root", str(tricky_dir), "--hook-stdin"],
                input="{malformed_json",
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(proc_bad_json.returncode, 2)
            self.assertIn("FAIL_CLOSED", proc_bad_json.stderr)

            proc_empty = subprocess.run(
                [sys.executable, "-I", str(ROOT / "bootstrap" / "publish_gate.py"), "--project-root", str(tricky_dir), "--hook-stdin"],
                input="",
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(proc_empty.returncode, 2)


if __name__ == "__main__":
    unittest.main()
