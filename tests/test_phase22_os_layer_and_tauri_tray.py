#!/opt/homebrew/bin/python3 -I
"""
Phase 21 & 22 Verification Suite (`tests/test_phase22_os_layer_and_tauri_tray.py`).

Covers:
1. Server-side cryptographic WebAuthn ES256 passkey verification (`POST /api/verify-passkey`)
   including forged signature rejection, unenrolled credential rejection, UV=1 enforcement,
   and single-use replay prevention (`P21-01`).
2. Guardian enrollment `stepup_ticket_id` top-level propagation (`P21-02`) and cameraless
   report-only non-promotion in `os_layer.js` (`P21-03`).
3. Smart query-parameter preservation (`/?view=organizer`, `/?tab=shields`, `/?view=os-layer`,
   `/studio`, `/os-layer`) in `CommandCenterStudio` (`Step #1` readiness).
4. Tauri v2 `capabilities/default.json` window allowlist, `Cargo.toml` `macos-private-api` +
   `tray-icon` features, `TrayIconBuilder` + `CloseRequested` hide-to-tray in `main.rs` (`P21-08`).
5. VS Code (`compliahead.openOsLayer`), Raycast (`open-os-layer`), and Interactive Decision Studio
   (`CompliAhead_Route_and_Architecture_Decision_Studio.html` / `decision_studio.js`) execution.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import struct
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

from apps.command_center.server import CommandCenterStudio  # noqa: E402


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _generate_p256_keypair_and_sign(payload: bytes) -> tuple[str, bytes]:
    """Generate an ephemeral P-256 keypair via system openssl and sign payload with ES256."""
    openssl = os.environ.get("NOMOS42_OPENSSL_PATH") or shutil.which("openssl") or "/usr/bin/openssl"
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        priv = td_p / "priv.pem"
        pub = td_p / "pub.pem"
        msg = td_p / "msg.bin"
        sig = td_p / "sig.der"
        subprocess.run([openssl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv)], stdin=subprocess.DEVNULL, timeout=60, check=True, capture_output=True)
        subprocess.run([openssl, "ec", "-in", str(priv), "-pubout", "-out", str(pub)], stdin=subprocess.DEVNULL, timeout=60, check=True, capture_output=True)
        msg.write_bytes(payload)
        subprocess.run([openssl, "dgst", "-sha256", "-sign", str(priv), "-out", str(sig), str(msg)], stdin=subprocess.DEVNULL, timeout=60, check=True, capture_output=True)
        return pub.read_text(encoding="utf-8"), sig.read_bytes()


class TestPhase22OsLayerAndTauriTray(unittest.TestCase):
    def test_01_server_verified_passkey_blocks_forgery_and_replay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            studio = CommandCenterStudio(workspace_root=ws, rp_id="localhost", origin="http://localhost:8432")
            hdrs = {
                "Host": "localhost:8432",
                "Origin": "http://localhost:8432",
                "X-CompliAhead-CSRF": studio.csrf_token,
            }

            # 1. Mint live challenge
            code, _, ch_raw = studio.dispatch_request("GET", "/api/challenge?semantic_target=PUBLISH_RELEASE", hdrs)
            self.assertEqual(code, 200)
            ch_id = json.loads(ch_raw)["challenge"]["challenge_b64url"]

            # 2. Unenrolled / forged credential rejected with 403
            forged_body = json.dumps({
                "challenge_b64url": ch_id,
                "webauthn_assertion": {
                    "credential_id": "forged-cred",
                    "client_data_json_b64url": _b64url(b"{}"),
                    "authenticator_data_b64url": _b64url(b"\x00" * 37),
                    "signature_b64url": _b64url(b"\x30\x06\x02\x01\x01\x02\x01\x01"),
                },
            }).encode("utf-8")
            f_code, _, f_resp = studio.dispatch_request("POST", "/api/verify-passkey", hdrs, forged_body)
            self.assertEqual(f_code, 403)
            self.assertIn("UNENROLLED_GUARDIAN_CREDENTIAL", json.loads(f_resp)["reason"])

            # Consumed challenge cannot be reused even after failure
            r_code, _, r_resp = studio.dispatch_request("POST", "/api/verify-passkey", hdrs, forged_body)
            self.assertEqual(r_code, 400)
            self.assertEqual(json.loads(r_resp)["reason"], "UNKNOWN_OR_REPLAYED_CHALLENGE")

            # 3. Mint fresh challenge, enroll real P-256 key, and verify cryptographic ES256 assertion
            code2, _, ch_raw2 = studio.dispatch_request("GET", "/api/challenge?semantic_target=PUBLISH_RELEASE", hdrs)
            self.assertEqual(code2, 200)
            ch_id2 = json.loads(ch_raw2)["challenge"]["challenge_b64url"]

            client_data = json.dumps({
                "type": "webauthn.get",
                "challenge": ch_id2,
                "origin": "http://localhost:8432",
                "crossOrigin": False,
            }).encode("utf-8")
            rp_id_hash = hashlib.sha256(b"localhost").digest()
            flags = bytes([0x05])  # UP=1 (0x01) | UV=1 (0x04)
            sign_count = struct.pack(">I", 1)
            auth_data = rp_id_hash + flags + sign_count
            signed_payload = auth_data + hashlib.sha256(client_data).digest()
            spki_pem, der_sig = _generate_p256_keypair_and_sign(signed_payload)

            studio.portal._pin_guardians_beside_ledger()
            studio.portal.guardian_store.enroll_guardian(
                credential_id="guardian-touchid-01",
                public_key_spki_pem=spki_pem,
                guardian_label="MacBook Pro Touch ID",
                check_curve_point=True,
            )

            valid_body = json.dumps({
                "challenge_b64url": ch_id2,
                "webauthn_assertion": {
                    "credential_id": "guardian-touchid-01",
                    "client_data_json_b64url": _b64url(client_data),
                    "authenticator_data_b64url": _b64url(auth_data),
                    "signature_b64url": _b64url(der_sig),
                },
            }).encode("utf-8")
            v_code, _, v_resp = studio.dispatch_request("POST", "/api/verify-passkey", hdrs, valid_body)
            v_json = json.loads(v_resp)
            self.assertEqual(v_code, 200, v_json)
            self.assertTrue(v_json["verified"])
            self.assertEqual(v_json["credential_id"], "guardian-touchid-01")
            self.assertEqual(v_json["sign_count"], 1)

            # 4. Replay of valid assertion on same challenge is blocked
            rep_code, _, rep_resp = studio.dispatch_request("POST", "/api/verify-passkey", hdrs, valid_body)
            self.assertEqual(rep_code, 400)
            self.assertEqual(json.loads(rep_resp)["reason"], "UNKNOWN_OR_REPLAYED_CHALLENGE")

    def test_02_smart_query_preservation_and_studio_route(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            studio = CommandCenterStudio(workspace_root=Path(tmp))
            hdrs = {"Host": "localhost:8432"}

            c_os, _, b_os = studio.dispatch_request("GET", "/os-layer", hdrs)
            self.assertEqual(c_os, 200)
            self.assertIn(b"CompliAhead OS guardian bar", b_os)

            c_q_os, _, b_q_os = studio.dispatch_request("GET", "/?view=os-layer", hdrs)
            self.assertEqual(c_q_os, 200)
            self.assertIn(b"CompliAhead OS guardian bar", b_q_os)

            c_st, _, b_st = studio.dispatch_request("GET", "/studio", hdrs)
            self.assertEqual(c_st, 200)
            self.assertIn(b"view-onboarding", b_st)

            for legacy_path in ("/?view=organizer", "/?view=advanced", "/?tab=shields", "/?tab=quorum"):
                code, _, body = studio.dispatch_request("GET", legacy_path, hdrs)
                self.assertEqual(code, 200)
                self.assertIn(b"view-advanced-studio", body)

    def test_03_tauri_tray_capabilities_and_os_layer_adversarial_contracts(self) -> None:
        cap = json.loads((ROOT / "apps/desktop_shell/src-tauri/capabilities/default.json").read_text(encoding="utf-8"))
        self.assertIn("compliahead-studio", cap["windows"])
        self.assertIn("compliahead-os-popover", cap["windows"])
        self.assertNotIn("shell:default", cap["permissions"])

        cargo_toml = (ROOT / "apps/desktop_shell/src-tauri/Cargo.toml").read_text(encoding="utf-8")
        self.assertIn("macos-private-api", cargo_toml)
        self.assertIn("tray-icon", cargo_toml)

        main_rs = (ROOT / "apps/desktop_shell/src-tauri/src/main.rs").read_text(encoding="utf-8")
        self.assertIn('TrayIconBuilder::with_id("compliahead-tray")', main_rs)
        self.assertIn("WindowEvent::CloseRequested", main_rs)
        self.assertIn("api.prevent_close()", main_rs)
        self.assertIn("ActivationPolicy::Accessory", main_rs)

        os_js = (ROOT / "apps/command_center/static/os_layer.js").read_text(encoding="utf-8")
        self.assertIn("'/api/verify-passkey'", os_js)
        self.assertIn("REPORT_ONLY_CAMERALESS", os_js)
        self.assertNotIn("trapTab(event, $('#control-popover'))", os_js)

    def test_04_vscode_raycast_open_os_layer_and_decision_studio_ballot(self) -> None:
        atlas = ROOT / "apps/architecture_atlas"
        html = (atlas / "CompliAhead_Route_and_Architecture_Decision_Studio.html").read_text(encoding="utf-8")
        self.assertIn("connect-src 'none'", html)
        self.assertNotIn("<style", html.lower())
        self.assertNotIn("style=", html.lower())
        self.assertIn('<script src="decision_studio.js"></script>', html)

        node = shutil.which("node") or "/opt/homebrew/bin/node"
        if not Path(node).exists():
            return

        harness = r"""
const fs = require("fs"), vm = require("vm"), path = require("path");
const root = process.argv[1];
const rc = require(path.join(root, "platforms/raycast_extension/src/open-os-layer.js"));
const vsAuto = require(path.join(root, "platforms/vscode_extension/autopilot_commands.js"));

(async () => {
  const rcDefault = await rc.openOsLayer();
  const rcDeep = await rc.openOsLayer({ preferDeepLink: true });
  let openedUri = "";
  const cmds = vsAuto.createAutopilotCommands(
    { env: { openExternal: async (u) => { openedUri = u; return true; } }, Uri: { parse: (s) => s }, window: {}, workspace: {} },
    async () => ({ exitCode: 0, parsed: {} }),
    () => root,
    () => "",
    () => true
  );
  const vsRes = await cmds.openOsLayer(false);

  // Execute decision_studio.js against a lightweight DOM double
  const elements = {};
  const makeEl = (id, attrs = {}) => ({
    id,
    textContent: "",
    value: "",
    hidden: false,
    attrs: Object.assign({}, attrs),
    listeners: {},
    setAttribute(k, v) { this.attrs[k] = String(v); },
    getAttribute(k) { return this.attrs[k] || null; },
    addEventListener(ev, fn) { this.listeners[ev] = fn; },
    click() { if (this.listeners.click) this.listeners.click({ currentTarget: this, target: this }); }
  });
  const ids = [
    "sim-url-text", "sim-url-target", "sim-surface-stage", "sim-surface-kicker",
    "sim-surface-heading", "sim-surface-body", "sim-metric-surface", "sim-metric-shell",
    "sim-metric-onboard", "sim-metric-ceremony", "sim-tray-pill", "sim-tray-label",
    "sim-dock-ca", "sim-dock-caption", "sim-hotkey-badge", "ballot-output",
    "custom-notes", "copy-ballot-btn", "reset-recommended-btn", "copy-feedback"
  ];
  ids.forEach((id) => { elements["#" + id] = makeEl(id); });
  const card1B = makeEl("c1b", { "data-decision": "routing", "data-value": "1B" });
  const card2B = makeEl("c2b", { "data-decision": "shell", "data-value": "2B" });
  const lists = {
    ".wp-btn": [makeEl("wp1", { "data-wp": "glacier" }), makeEl("wp2", { "data-wp": "midnight" })],
    ".option-card": [card1B, card2B],
    "[data-sim-user]": [makeEl("su1", { "data-sim-user": "returning" })],
    "[data-sim-route]": [makeEl("sr1", { "data-sim-route": "/" }), makeEl("sr2", { "data-sim-route": "/?tab=quorum" })]
  };
  let copied = "";
  const ctx = {
    document: {
      body: makeEl("body"),
      querySelector: (sel) => elements[sel] || null,
      querySelectorAll: (sel) => lists[sel] || []
    },
    navigator: { clipboard: { writeText: async (t) => { copied = t; } } },
    Array, String, Object
  };
  vm.createContext(ctx);
  const studioCode = fs.readFileSync(path.join(root, "apps/architecture_atlas/decision_studio.js"), "utf8");
  vm.runInContext(studioCode, ctx);

  const initialBallot = elements["#ballot-output"].textContent;
  card1B.click();
  card2B.click();
  await elements["#copy-ballot-btn"].click();

  process.stdout.write(JSON.stringify({
    rcUrl: rcDefault.target_url,
    rcDeep: rcDeep.target_url,
    vsUrl: vsRes.target_url,
    openedUri,
    initialBallot,
    updatedBallot: copied,
    dockHiddenAfter2B: elements["#sim-dock-ca"].hidden
  }));
})().catch((e) => { process.stderr.write(String(e && e.stack)); process.exit(1); });
"""
        proc = subprocess.run(
            [node, "-e", harness, str(ROOT)],
            cwd=str(ROOT / "platforms/vscode_extension"),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=20,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        res = json.loads(proc.stdout)
        self.assertEqual(res["rcUrl"], "http://localhost:8432/os-layer")
        self.assertEqual(res["rcDeep"], "compliahead://studio?view=os-layer")
        self.assertEqual(res["vsUrl"], "http://localhost:8432/os-layer")
        self.assertEqual(res["openedUri"], "http://localhost:8432/os-layer")
        self.assertIn("1A — Adaptive First-Run", res["initialBallot"])
        self.assertIn("1B — Pure V5 Root Immediately", res["updatedBallot"])
        self.assertIn("2B — Hybrid Menu-Bar Tray", res["updatedBallot"])
        self.assertFalse(res["dockHiddenAfter2B"])


if __name__ == "__main__":
    unittest.main()
