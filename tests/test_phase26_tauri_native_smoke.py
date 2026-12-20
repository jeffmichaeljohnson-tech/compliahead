#!/opt/homebrew/bin/python3 -I
"""
Phase 26 Native Tauri v2 Smoke Suite (`tests/test_phase26_tauri_native_smoke.py`).

1. `governance/audit_logs/claude_phase24_cross_vendor_audit.json` passes `scan_external_agent_handoff_json`
   and `verify_bidirectional_cross_vendor_impartiality`; every finding carries F57 fields, a single primary
   `line_range`, well-formed `related_locations`, and findings are ordered most severe first.
2. `apps/desktop_shell/tauri.conf.json` and `src-tauri/tauri.conf.json` agree on window labels, CSP and
   deep-link schemes, and both windows are created hidden.
3. `src-tauri` source invariants: `main.rs` <= 380 LOC, test-only `mod shell_guards;`, the guardian launch path
   never shows or hides the studio window at startup, and `cargo metadata --offline` parses the manifest when
   cargo and its registry cache exist (skipped otherwise).
4. `deep_link_router.py` rejects double-encoded traversal and look-alike action names that the Rust prefix
   checks in `dispatch_validated_deep_link` would otherwise forward with `--execute`.
5. The macOS verifier `.app` scaffold contains zero symlinks (no Swift compile; the full build runs via the script).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine import scan_external_agent_handoff_json, verify_bidirectional_cross_vendor_impartiality  # noqa: E402

inferred_anger_or_yelling: bool = False

AUDIT_PATH = ROOT / "governance" / "audit_logs" / "claude_phase24_cross_vendor_audit.json"
SHELL = ROOT / "apps" / "desktop_shell"
SRC_TAURI = SHELL / "src-tauri"
CARGO_HOME = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo")
CARGO = CARGO_HOME / "bin" / "cargo"
SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
CLASSIFICATIONS = {"SUSPECTED_SECURITY_EXPOSURE", "CODE_DEFECT", "POLICY_GAP", "EDGE_CASE_HARDENING", "VERIFIED_CLEAN"}
TIERS = {"VERIFIED_PRIMARY_FACT", "BOUNDED_INFERENCE", "UNVERIFIED_HYPOTHESIS"}
STATUS_WORDS = {"Proposed", "Implemented", "Tested", "Verified"}
LINE_RANGE = re.compile(r"^L(\d+)(?:-L(\d+))?$")
CARGO_ENV_KEYS = ("PATH", "HOME", "TMPDIR", "LANG", "RUSTUP_HOME", "CARGO_HOME", "RUSTUP_TOOLCHAIN")


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


class TestPhase24CrossVendorAuditIntake(unittest.TestCase):
    def setUp(self) -> None:
        self.assertTrue(AUDIT_PATH.is_file() and not AUDIT_PATH.is_symlink())
        self.raw = _read(AUDIT_PATH)
        self.doc = json.loads(self.raw)

    def assert_location(self, loc: dict) -> None:
        self.assertTrue((ROOT / loc["file_path"]).is_file(), loc["file_path"])
        match = LINE_RANGE.match(loc["line_range"])
        self.assertIsNotNone(match, loc["line_range"])
        start, end = int(match.group(1)), int(match.group(2) or match.group(1))
        self.assertTrue(1 <= start <= end, loc["line_range"])

    def test_handoff_scan_and_cross_vendor_impartiality_pass(self) -> None:
        parsed = scan_external_agent_handoff_json(self.raw)
        att = parsed["iso_42006_cross_vendor_attestation"]
        self.assertEqual(att["artifact_group"], "phase24-os-layer-and-tauri-guardian")
        self.assertEqual(att["author_vendor_model"], "google:gemini-3.1-pro")
        self.assertTrue(att["auditor_vendor_model"].startswith("anthropic:"))
        verify_bidirectional_cross_vendor_impartiality(
            att["artifact_group"], att["author_vendor_model"], att["auditor_vendor_model"]
        )
        with self.assertRaises(PermissionError):
            verify_bidirectional_cross_vendor_impartiality(att["artifact_group"], att["author_vendor_model"], "google:other")

    def test_every_finding_carries_f57_fields_and_real_locations(self) -> None:
        findings = self.doc["findings"]
        self.assertGreater(len(findings), 0)
        self.assertEqual([f["id"] for f in findings], [f"CLAUDE-P24-{i:02d}" for i in range(1, len(findings) + 1)])
        for f in findings:
            with self.subTest(finding=f["id"]):
                self.assertIn(f["severity"], SEVERITY_RANK)
                self.assertIn(f["classification"], CLASSIFICATIONS)
                self.assertIn(f["epistemic_tier"], TIERS)
                self.assertNotIn("measured_access_log_hash", f)
                self.assert_location(f)
                for loc in f.get("related_locations", []):
                    self.assert_location(loc)
                self.assertTrue(f["description"].strip() and f["recommended_fix"].strip())

    def test_findings_are_ordered_most_severe_first(self) -> None:
        ranks = [SEVERITY_RANK[f["severity"]] for f in self.doc["findings"]]
        self.assertEqual(ranks, sorted(ranks))

    def test_summary_counts_match_findings(self) -> None:
        for sev in SEVERITY_RANK:
            self.assertEqual(self.doc["summary"][sev], sum(1 for f in self.doc["findings"] if f["severity"] == sev), sev)
        self.assertEqual(self.doc["summary"]["total"], len(self.doc["findings"]))

    def test_lane_changes_use_status_words_and_name_real_files(self) -> None:
        changes = self.doc["lane2_changes"]
        self.assertGreater(len(changes), 0)
        ids = {f["id"] for f in self.doc["findings"]}
        for change in changes:
            with self.subTest(change=change["change_id"]):
                self.assertTrue(set(change["status"]) <= STATUS_WORDS, change["status"])
                self.assertNotIn("Verified", change["status"])
                for rel in change["files"]:
                    self.assertTrue((ROOT / rel).is_file(), rel)
                self.assertTrue(set(change.get("addresses", [])) <= ids)


class TestTauriConfigParity(unittest.TestCase):
    def setUp(self) -> None:
        self.outer = json.loads(_read(SHELL / "tauri.conf.json"))
        self.inner = json.loads(_read(SRC_TAURI / "tauri.conf.json"))

    def test_window_labels_csp_and_schemes_align(self) -> None:
        labels = [[w["label"] for w in conf["app"]["windows"]] for conf in (self.outer, self.inner)]
        self.assertEqual(labels[0], labels[1])
        self.assertEqual(labels[0], ["compliahead-studio", "compliahead-os-popover"])
        self.assertEqual(self.outer["app"]["security"]["csp"], self.inner["app"]["security"]["csp"])
        self.assertNotIn("unsafe-inline", self.outer["app"]["security"]["csp"])
        for conf in (self.outer, self.inner):
            self.assertEqual(conf["plugins"]["deep-link"]["desktop"]["schemes"], ["compliahead"])

    def test_both_windows_start_hidden_in_both_copies(self) -> None:
        for conf in (self.outer, self.inner):
            for win in conf["app"]["windows"]:
                with self.subTest(window=win["label"]):
                    self.assertIs(win["visible"], False)

    def test_studio_window_opaque_and_popover_transparent_with_separate_host_modes(self) -> None:
        for conf in (self.outer, self.inner):
            wins = {w["label"]: w for w in conf["app"]["windows"]}
            self.assertIs(wins["compliahead-studio"]["transparent"], False)
            self.assertIs(wins["compliahead-os-popover"]["transparent"], True)
        os_js = _read(ROOT / "apps/command_center/static/os_layer.js")
        os_css = _read(ROOT / "apps/command_center/static/os_layer.css")
        self.assertIn("data-host', 'tauri-studio'", os_js)
        self.assertIn("layout: isTauriStudio ? 'islands' : 'compact'", os_js)
        self.assertIn("!isTauriPopover && !isTauriStudio", os_js)
        self.assertIn('body[data-host="tauri-native"] .glass{background:#0f1924;', os_css)
        self.assertIn('body[data-host="tauri-native"] .toast{box-shadow:none;', os_css)
        self.assertIn('html[data-host="tauri-studio"],body[data-host="tauri-studio"]{background:#0a1019;', os_css)
        self.assertNotIn("0 24px 62px", os_css.split('body[data-host="tauri-native"] .glass{')[1].split("}")[0])

    def test_capabilities_stay_least_privilege(self) -> None:
        cap = json.loads(_read(SRC_TAURI / "capabilities" / "default.json"))
        self.assertEqual(sorted(cap["permissions"]), ["core:default", "deep-link:default"])
        self.assertEqual(sorted(cap["windows"]), ["compliahead-os-popover", "compliahead-studio"])


class TestSrcTauriInvariants(unittest.TestCase):
    def setUp(self) -> None:
        self.main_rs = _read(SRC_TAURI / "src" / "main.rs")
        self.guards = _read(SRC_TAURI / "src" / "shell_guards.rs")

    def test_sources_are_regular_files_within_loc_budget(self) -> None:
        for rel in ("Cargo.toml", "Cargo.lock", "build.rs", "tauri.conf.json", "capabilities/default.json",
                    "icons/icon.png", "src/main.rs", "src/shell_guards.rs"):
            p = SRC_TAURI / rel
            with self.subTest(path=rel):
                self.assertTrue(p.is_file() and not p.is_symlink())
        self.assertLessEqual(len(self.main_rs.splitlines()), 380)
        self.assertLessEqual(len(self.guards.splitlines()), 380)

    def test_rust_guard_tests_are_wired_test_only(self) -> None:
        self.assertIn("#[cfg(test)]\nmod shell_guards;", self.main_rs)
        for fn in ("validate_deep_link_surface", "validated_navigation_url", "guardian_mode_for"):
            self.assertIn(fn, self.guards)
            self.assertIn(f"fn {fn}(", self.main_rs)
        self.assertGreaterEqual(len(re.findall(r"^#\[test\]$", self.guards, flags=re.M)), 10)
        for probe in ('"//evil.example"', '"/admin"', '"/%2e%2e/admin"', '"/?tab=quorum"', "a&b"):
            self.assertIn(probe, self.guards)
        self.assertNotIn("set_var", self.guards)
        self.assertNotIn("remove_var", self.guards)

    def test_guardian_env_key_feeds_the_tested_pure_helper(self) -> None:
        self.assertIn('guardian_mode_for(std::env::var("COMPLIAHEAD_SHELL_MODE").ok().as_deref())', self.main_rs)
        self.assertIn('matches!(shell_mode, Some("guardian" | "accessory"))', self.main_rs)

    def test_guardian_launch_never_shows_or_hides_studio_at_startup(self) -> None:
        start = self.main_rs.index("fn setup_menu_bar_guardian")
        body = self.main_rs[start:self.main_rs.index("let tray_menu", start)]
        self.assertIn('let guardian = cfg!(target_os = "macos") && pure_guardian_mode_enabled();', body)
        self.assertNotIn("activate_studio_window", body)
        self.assertNotIn(".hide()", body)
        self.assertNotIn(".show()", body)
        self.assertIn("tauri::RunEvent::Ready if !pure_guardian_mode_enabled() => activate_studio_window(app_handle)", self.main_rs)

    @unittest.skipUnless(CARGO.is_file() and (CARGO_HOME / "registry" / "cache").is_dir(),
                         "cargo or offline registry cache unavailable")
    def test_cargo_manifest_parses_offline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = {k: v for k, v in os.environ.items() if k in CARGO_ENV_KEYS}
            env["CARGO_TARGET_DIR"] = str(Path(tmp) / "target")
            try:
                proc = subprocess.run(
                    [str(CARGO), "metadata", "--offline", "--no-deps", "--format-version", "1",
                     "--manifest-path", str(SRC_TAURI / "Cargo.toml")],
                    capture_output=True, text=True, timeout=60, env=env, check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                self.skipTest(f"cargo not runnable here: {exc}")
            if proc.returncode != 0 and ("sandbox" in proc.stderr.lower() or "operation not permitted" in proc.stderr.lower()):
                self.skipTest("cargo blocked by sandbox")
            self.assertEqual(proc.returncode, 0, proc.stderr[-400:])
            meta = json.loads(proc.stdout)
            self.assertEqual([p["name"] for p in meta["packages"]], ["compliahead-desktop-shell"])
            self.assertFalse((Path(tmp) / "target").exists())


class TestDeepLinkRouterBackstop(unittest.TestCase):
    def route(self, uri: str) -> tuple[int, dict]:
        proc = subprocess.run(
            [sys.executable, "-I", str(SHELL / "deep_link_router.py"), uri],
            cwd=str(ROOT), capture_output=True, text=True, timeout=30, check=False,
        )
        return proc.returncode, json.loads(proc.stdout)

    def test_double_encoded_traversal_is_rejected(self) -> None:
        code, out = self.route("compliahead://studio?tab=%252e%252e")
        self.assertEqual(code, 2)
        self.assertIs(out["valid"], False)
        self.assertTrue(out["error"].startswith("INVALID_STUDIO_TAB"), out)

    def test_prefix_lookalike_actions_are_rejected_before_execute(self) -> None:
        for uri in ("compliahead://pairing?session_id=abc", "compliahead://trademarks", "compliahead://studiox"):
            with self.subTest(uri=uri):
                code, out = self.route(uri)
                self.assertEqual(code, 2)
                self.assertTrue(out["error"].startswith("UNKNOWN_DEEP_LINK_ACTION"), out)

    def test_router_shaped_studio_link_yields_allowlisted_path(self) -> None:
        code, out = self.route("compliahead://studio?tab=quorum")
        self.assertEqual(code, 0)
        self.assertEqual(out["navigation_path"], "/?tab=quorum")


class TestMacOSAppBundleScaffold(unittest.TestCase):
    def test_scaffold_has_plist_and_zero_symlinks(self) -> None:
        from scripts.build_macos_app_bundle import build_macos_verifier_app_bundle

        with tempfile.TemporaryDirectory() as tmp:
            res = build_macos_verifier_app_bundle(Path(tmp) / "dist", compile_binary=False, workspace_root=ROOT)
            bundle = Path(res["bundle_path"])
            self.assertTrue((bundle / "Contents" / "Info.plist").is_file())
            self.assertTrue(res["zero_symlinks_verified"])
            self.assertEqual([p for p in bundle.rglob("*") if p.is_symlink()], [])
        self.assertFalse(Path(tmp).exists())


if __name__ == "__main__":
    unittest.main()
