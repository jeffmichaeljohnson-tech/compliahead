#!/opt/homebrew/bin/python3 -I
"""
Phase 24 Item 1 Ballot End-to-End Verification Suite (`tests/test_phase24_item1_ballot_wiring.py`).

Verifies the Human Owner's locked Item 1 Architecture & Route Decision Ballot (`REQ-48`):
1. `1A` Entry Route (`/`): Adaptive First-Run -> V5 OS-Layer Root (`/studio`, `/onboarding`, `/?tab=...`, `/?view=...` preserved).
2. `2A` macOS Shell Posture: Pure Menu-Bar Guardian (`ActivationPolicy::Accessory` by default, zero Dock icon until Full Studio opens, restores `Accessory` on Studio close).
3. `3A` Progressive Two-Tier Onboarding & Covenant: 15s 3-Step V5 Quick Setup auto-opens on unconfigured `/`, then quiet 400px V5 popover on return; inline 95/5 HMAC Covenant status + signing at Release Gate (`COVENANT_SIGNATURE_REQUIRED` before hardware passkey release).
4. `4A` Shortcut & Step-Up: Focused `Cmd+K` (`⌘K`) only (no `⌥ Space` or global OS shortcut plugin) + Touch ID Passkey & Paired Device Code.
5. `glacier` Preferred Light Field: Default `data-scene="glacier"` with `onboarding_state.json` scene persistence.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

ROOT = Path(__file__).resolve().parents[1]
for extra in (str(ROOT), str(ROOT / "tests")):
    if extra not in sys.path:
        sys.path.insert(0, extra)

from apps.command_center.autopilot_detail_routes import (  # noqa: E402
    load_covenant_status,
    validate_onboarding_draft,
)
from apps.command_center.http_transport import (  # noqa: E402
    STATIC_ROUTES,
    create_command_center_http_server,
)
from apps.command_center.server import CommandCenterStudio  # noqa: E402
from test_phase18_full_surface_wiring import NODE_HARNESS, _free_port, _page_tree  # noqa: E402

STATIC = ROOT / "apps/command_center/static"
NODE = shutil.which("node") or "/opt/homebrew/bin/node"


class TestBallot1ARoutingAndSurfaces(unittest.TestCase):
    def test_root_serves_v5_os_layer_while_studio_onboarding_and_query_routes_preserve_classic(self) -> None:
        self.assertEqual(STATIC_ROUTES["/"][0], "os_layer.html")
        self.assertEqual(STATIC_ROUTES["/os-layer"][0], "os_layer.html")
        self.assertEqual(STATIC_ROUTES["/studio"][0], "index.html")
        self.assertEqual(STATIC_ROUTES["/onboarding"][0], "index.html")

        with tempfile.TemporaryDirectory() as tmp:
            studio = CommandCenterStudio(workspace_root=Path(tmp))
            hdrs = {"Host": "localhost:8432"}

            for v5_path in ("/", "/?host=tauri", "/os-layer", "/?view=os-layer", "/?view=os_layer"):
                with self.subTest(v5_path=v5_path):
                    code, out_hdrs, body = studio.dispatch_request("GET", v5_path, hdrs)
                    self.assertEqual(code, 200)
                    self.assertNotIn("unsafe-inline", out_hdrs.get("Content-Security-Policy", ""))
                    self.assertIn(b"CompliAhead OS guardian bar", body)
                    self.assertNotIn(b"view-advanced-studio", body)

            for classic_path in (
                "/studio",
                "/onboarding",
                "/index.html",
                "/?view=organizer",
                "/?view=advanced",
                "/?view=onboarding",
                "/?tab=shields",
                "/?tab=quorum",
                "/?tab=tab-verify",
                "/?tab=inchat",
            ):
                with self.subTest(classic_path=classic_path):
                    code, _, body = studio.dispatch_request("GET", classic_path, hdrs)
                    self.assertEqual(code, 200)
                    self.assertIn(b"view-advanced-studio", body)

            sc_surf, _, raw_surf = studio.dispatch_request("GET", "/api/surfaces", hdrs)
            self.assertEqual(sc_surf, 200)
            surf = json.loads(raw_surf)
            by_path = {row["path"]: row for row in surf["http_surfaces"]}
            for required in ("/", "/os-layer", "/studio", "/onboarding"):
                self.assertIn(required, by_path)
                self.assertEqual(by_path[required]["status_code"], 200)
                self.assertTrue(by_path[required]["live"])


class TestBallot2APureMenuBarGuardian(unittest.TestCase):
    def test_tauri_main_rs_defaults_to_pure_accessory_guardian_and_restores_on_studio_close(self) -> None:
        main_rs_path = ROOT / "apps/desktop_shell/src-tauri/src/main.rs"
        main_rs = main_rs_path.read_text(encoding="utf-8")
        self.assertLessEqual(len(main_rs.splitlines()), 380)

        # 2A: Pure Menu-Bar Guardian is the default on macOS (not gated behind == Some("accessory"))
        self.assertIn("fn pure_guardian_mode_enabled() -> bool", main_rs)
        self.assertNotIn('== Some("accessory")', main_rs)
        self.assertIn("ActivationPolicy::Accessory", main_rs)
        self.assertIn("ActivationPolicy::Regular", main_rs)
        self.assertIn('"{STUDIO_ORIGIN}/studio"', main_rs)
        self.assertIn('path == "/studio"', main_rs)

        # Closing compliahead-studio hides it and restores Accessory mode (zero Dock icon)
        self.assertIn('"compliahead-studio"', main_rs)
        self.assertGreaterEqual(main_rs.count("ActivationPolicy::Accessory"), 2)

        # 4A: Zero global OS hotkey plugins in Cargo.toml or tauri.conf.json
        cargo_toml = (ROOT / "apps/desktop_shell/src-tauri/Cargo.toml").read_text(encoding="utf-8")
        self.assertNotIn("global-shortcut", cargo_toml)
        tauri_conf = json.loads((ROOT / "apps/desktop_shell/tauri.conf.json").read_text(encoding="utf-8"))
        self.assertNotIn("global-shortcut", tauri_conf.get("plugins", {}))


class TestBallot3AOnboardingAndCovenantBackend(unittest.TestCase):
    def test_onboarding_draft_allowlists_v5_setup_completed_and_scene_and_rejects_bad_inputs(self) -> None:
        ok_draft, err = validate_onboarding_draft(
            {"v5_setup_completed": True, "scene": "glacier", "beliefs_enabled": False}
        )
        self.assertEqual(err, "")
        self.assertEqual(ok_draft, {"v5_setup_completed": True, "scene": "glacier", "beliefs_enabled": False})

        for valid_scene in ("glacier", "midnight", "graphite"):
            d, e = validate_onboarding_draft({"scene": valid_scene})
            self.assertEqual((d, e), ({"scene": valid_scene}, ""))

        bad_scene, err_scene = validate_onboarding_draft({"scene": "neon_pink"})
        self.assertIsNone(bad_scene)
        self.assertEqual(err_scene, "INVALID_SCENE")

        bad_flag, err_flag = validate_onboarding_draft({"v5_setup_completed": "yes"})
        self.assertIsNone(bad_flag)
        self.assertEqual(err_flag, "INVALID_V5_SETUP_COMPLETED")

    def test_concurrent_onboarding_state_merges_never_clobber_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            studio = CommandCenterStudio(workspace_root=ws, origin="http://localhost:8432")
            hdrs = {
                "Host": "localhost:8432",
                "Origin": "http://localhost:8432",
                "Content-Type": "application/json",
                "X-CompliAhead-CSRF": studio.csrf_token,
            }
            patches = [
                {"v5_setup_completed": True},
                {"beliefs_enabled": True},
                {"scene": "glacier"},
                {"regions": ["us", "eu"]},
                {"always_on": True},
                {"auto_stage_fixes": True},
            ]
            barrier = threading.Barrier(len(patches))
            codes: list[int] = []

            def _worker(patch: dict[str, object]) -> None:
                barrier.wait(timeout=10)
                code, _, _ = studio.dispatch_request(
                    "POST",
                    "/api/autopilot/onboarding-state",
                    hdrs,
                    json.dumps({"state": patch}).encode("utf-8"),
                )
                codes.append(code)

            threads = [threading.Thread(target=_worker, args=(p,), daemon=True) for p in patches]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10)
            self.assertEqual(codes, [200] * len(patches))
            final_raw = json.loads((ws / ".nomos42_data/autopilot/onboarding_state.json").read_text(encoding="utf-8"))
            self.assertTrue(final_raw["quick_setup_completed"])
            self.assertNotIn("v5_setup_completed", final_raw)
            self.assertTrue(final_raw["beliefs_enabled"])
            self.assertEqual(final_raw["scene"], "glacier")
            self.assertEqual(final_raw["regions"], ["us", "eu"])
            self.assertTrue(final_raw["always_on"])
            self.assertTrue(final_raw["auto_stage_fixes"])

    def test_covenant_status_reflects_signed_file_rejects_symlink_and_honors_all_caps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            for rel in ("governance/CORE-VALUES-MASTER.md", "governance/AIMS_AND_GDPR_CHARTER.json", "standards/domain_rules.json"):
                dst = ws / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes((ROOT / rel).read_bytes())

            self.assertFalse(load_covenant_status(ws)["signed"])

            studio = CommandCenterStudio(workspace_root=ws, origin="http://localhost:8432")
            hdrs_get = {"Host": "localhost:8432"}
            hdrs_post = {
                "Host": "localhost:8432",
                "Origin": "http://localhost:8432",
                "Content-Type": "application/json",
                "X-CompliAhead-CSRF": studio.csrf_token,
            }

            st_code, _, st_raw = studio.dispatch_request("GET", "/api/autopilot/status", hdrs_get)
            self.assertEqual(st_code, 200)
            self.assertFalse(json.loads(st_raw)["covenant"]["signed"])

            # Sign with ALL CAPS confirmation ("I ACCEPT") enforcing accessibility neutrality
            sign_payload = {
                "compliance_tier": "builder",
                "core_values_mode": "founder_default",
                "accountable_human_name": "ADA LOVELACE",
                "accountable_human_email": "ada@analytical.example",
                "covenant_confirmation": "I ACCEPT",
                "sign_covenant": True,
            }
            c_code, _, c_raw = studio.dispatch_request(
                "POST", "/api/questionnaire-evaluate", hdrs_post, json.dumps(sign_payload).encode("utf-8")
            )
            self.assertEqual(c_code, 200, c_raw)
            c_json = json.loads(c_raw)
            self.assertTrue(c_json["covenant_persisted"])
            self.assertFalse(c_json["signed_covenant"]["accessibility_neutrality"]["inferred_anger_or_yelling"])

            cov_status = load_covenant_status(ws)
            self.assertTrue(cov_status["signed"])
            self.assertEqual(cov_status["accountable_human_name"], "ADA LOVELACE")
            self.assertEqual(len(cov_status["covenant_payload_sha256"]), 64)

            st_code2, _, st_raw2 = studio.dispatch_request("GET", "/api/autopilot/status", hdrs_get)
            self.assertEqual(st_code2, 200)
            self.assertTrue(json.loads(st_raw2)["covenant"]["signed"])

            # Symlinked covenant file must fail closed (signed=False)
            cov_file = ws / "governance" / "HUMAN_AI_COMPLIANCE_COVENANT.json"
            moved = ws / "moved_covenant.json"
            cov_file.rename(moved)
            os.symlink(moved, cov_file)
            self.assertFalse(load_covenant_status(ws)["signed"])


PHASE24_DOM_SCENARIOS = r"""
  async firstRunRoot() {
    report.initialScene = document.body.getAttribute("data-scene");
    report.menuPillText = $("menu-pill").textContent;
    report.menuPillAria = $("menu-pill").getAttribute("aria-label");
    await until(() => $("live-telemetry-badge").getAttribute("data-live") === "true", "live telemetry");
    await until(() => $("ceremony-layer").getAttribute("hidden") === null && $("onboard-view").getAttribute("hidden") === null, "auto-open 3-step v5 setup on unconfigured /");
    report.autoOpenedMode = $("ceremony-cluster").getAttribute("data-ceremony");

    // Step 1 -> Step 2 (toggle optional beliefs) -> Step 3 -> Save preferences
    $("onboard-next").click();
    $("beliefs-toggle").click();
    $("onboard-next").click();
    report.step3Label = $("onboard-next-label").textContent;
    $("onboard-next").click();
    await until(() => $("ceremony-layer").getAttribute("hidden") !== null, "setup modal closes after save");
    report.layoutAfterSetup = document.body.getAttribute("data-layout");
    report.popoverVisibleAfterSetup = $("control-popover").getAttribute("hidden") === null;

    // 4A: Focused Cmd+K opens and closes Spotlight; Alt+Space does NOT toggle popover
    const fireKey = (ev) => (documentListeners.keydown || []).slice().forEach((fn) => fn(Object.assign({ preventDefault() {} }, ev)));
    fireKey({ key: " ", code: "Space", altKey: true, metaKey: false, ctrlKey: false });
    report.popoverStillOpenAfterAltSpace = $("control-popover").getAttribute("hidden") === null;
    fireKey({ key: "k", code: "KeyK", metaKey: true, ctrlKey: false, altKey: false });
    report.spotlightOpenOnCmdK = $("spotlight-layer").getAttribute("hidden") === null;
    fireKey({ key: "k", code: "KeyK", metaKey: true, ctrlKey: false, altKey: false });
    report.spotlightClosedOnSecondCmdK = $("spotlight-layer").getAttribute("hidden") !== null;
  },
  async returningAndReleaseGate() {
    await until(() => $("live-telemetry-badge").getAttribute("data-live") === "true", "returning live telemetry");
    await wait(60);
    report.returningModalHidden = $("ceremony-layer").getAttribute("hidden") !== null;
    report.returningPopoverVisible = $("control-popover").getAttribute("hidden") === null;
    report.sceneOnReturn = document.body.getAttribute("data-scene");

    // Open Release Gate: Covenant starts unsigned and blocks hardware passkey verify
    $("authorize-release").click();
    await until(() => /^Confirm code:\s*\d+/.test($("confirmation-label").textContent), "challenge minted");
    report.initialCovenantPill = $("covenant-gate-pill").textContent;
    $("verify-hardware-passkey").click();
    report.unsignedHardwareMsg = $("ceremony-message").textContent;

    // Sign 95/5 Covenant inline at Release Gate (ALL CAPS confirmation)
    $("cov-human-name").value = "Grace Hopper";
    $("cov-human-email").value = "grace@compiler.example";
    $("cov-confirm-input").value = "I ACCEPT";
    $("sign-gate-covenant").click();
    await until(() => $("covenant-gate-pill").textContent.includes("Signed"), "inline covenant signed");
    report.signedCovenantPill = $("covenant-gate-pill").textContent;
    report.signedFormHidden = $("covenant-sign-form").getAttribute("hidden") !== null;

    // Complete ceremony and inspect receipt covenant binding
    const code = ($("confirmation-label").textContent.match(/Confirm code:\s*(\d+)/) || [0, "42"])[1];
    $("simulate-passkey").click();
    document.querySelectorAll("#watch-card [data-number]").find((b) => b.getAttribute("data-number") === code).click();
    await until(() => $("receipt-view").getAttribute("hidden") === null, "receipt issued");
    report.receipt = JSON.parse($("receipt-json").textContent);
  },
"""


@unittest.skipUnless(Path(NODE).exists(), "node is required")
class TestBallot4AShortcutSceneAndProgressiveDom(unittest.TestCase):
    def _run_dom(self, scenario: str, path: str, base: str) -> dict:
        harness = NODE_HARNESS.replace("const scenarios = {", "const scenarios = {" + PHASE24_DOM_SCENARIOS, 1)
        spec = {
            "scenario": scenario,
            "path": path,
            "base": base,
            "tree": _page_tree(STATIC / "os_layer.html"),
            "scripts": [str(STATIC / "sensor_sdk.js"), str(STATIC / "os_layer.js")],
        }
        proc = subprocess.run([NODE, "-e", harness], input=json.dumps(spec), capture_output=True, text=True, encoding="utf-8", timeout=90, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr[-1500:])
        report = json.loads(proc.stdout)
        self.assertEqual(report["errors"], [], report)
        return report

    def test_first_run_root_setup_cmd_k_glacier_and_inline_release_gate_covenant(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            for rel in ("governance/CORE-VALUES-MASTER.md", "governance/AIMS_AND_GDPR_CHARTER.json", "standards/domain_rules.json"):
                dst = ws / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes((ROOT / rel).read_bytes())

            port = _free_port()
            server, _ = create_command_center_http_server(port=port, workspace_root=ws)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            base = f"http://localhost:{port}"

            # 1. First-run visit to `/` auto-opens 3-step V5 setup, enforces Cmd+K only & glacier
            r1 = self._run_dom("firstRunRoot", "/", base)
            self.assertEqual(r1["initialScene"], "glacier")
            self.assertIn("⌘K", r1["menuPillText"])
            self.assertNotIn("Space", r1["menuPillText"])
            self.assertNotIn("Option Space", r1["menuPillAria"])
            self.assertEqual(r1["autoOpenedMode"], "onboarding")
            self.assertEqual(r1["layoutAfterSetup"], "compact")
            self.assertTrue(r1["popoverVisibleAfterSetup"])
            self.assertTrue(r1["popoverStillOpenAfterAltSpace"])
            self.assertTrue(r1["spotlightOpenOnCmdK"])
            self.assertTrue(r1["spotlightClosedOnSecondCmdK"])

            saved_draft = json.loads((ws / ".nomos42_data/autopilot/onboarding_state.json").read_text(encoding="utf-8"))
            self.assertTrue(saved_draft["quick_setup_completed"])
            self.assertNotIn("v5_setup_completed", saved_draft)
            self.assertEqual(r1["step3Label"], "Save preferences")
            self.assertTrue(saved_draft["beliefs_enabled"])
            self.assertEqual(saved_draft["scene"], "glacier")

            # 2. Returning visit to `/` stays quiet on V5 popover, then signs 95/5 Covenant at Release Gate
            r2 = self._run_dom("returningAndReleaseGate", "/", base)
            self.assertTrue(r2["returningModalHidden"])
            self.assertTrue(r2["returningPopoverVisible"])
            self.assertEqual(r2["sceneOnReturn"], "glacier")
            self.assertIn("Unsigned", r2["initialCovenantPill"])
            self.assertIn("COVENANT_SIGNATURE_REQUIRED", r2["unsignedHardwareMsg"])
            self.assertIn("Signed", r2["signedCovenantPill"])
            self.assertTrue(r2["signedFormHidden"])
            self.assertTrue((ws / "governance/HUMAN_AI_COMPLIANCE_COVENANT.json").is_file())
            self.assertTrue(r2["receipt"]["covenant"]["signed"])
            self.assertEqual(len(r2["receipt"]["covenant"]["payloadSha256"]), 64)


if __name__ == "__main__":
    unittest.main()
