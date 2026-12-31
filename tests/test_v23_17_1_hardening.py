#!/usr/bin/env python3
"""Regression tests for v23.17.1 adversarial red-team fixes and structural refactors."""

from __future__ import annotations

import io
import json
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.autopilot import oss_notice_applier as applier  # noqa: E402
from apps.command_center import autopilot_detail_routes as routes  # noqa: E402
from apps.command_center import covenant_store  # noqa: E402
from bootstrap.fs_file_lock import FileLockTimeout  # noqa: E402
from scripts import build_macos_app_bundle as mac_bundle  # noqa: E402


class _FakeStudio:
    def __init__(self, ws: Path) -> None:
        self.workspace_root = ws

    def _safe_json(self, body: dict, status: int = 200) -> tuple[int, dict]:
        return status, body


class TestV23171Hardening(unittest.TestCase):
    def test_oss_notices_post_and_cli_error_mapping_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            studio = _FakeStudio(ws)
            cases = [
                (FileLockTimeout("busy"), 503, "OSS_NOTICES_LOCK_TIMEOUT:FileLockTimeout"),
                (OSError("disk"), 503, "OSS_NOTICES_UNAVAILABLE:OSError"),
                (sqlite3.OperationalError("locked"), 503, "OSS_NOTICES_UNAVAILABLE:OperationalError"),
                (RuntimeError("RF-SYS-04"), 503, "OSS_NOTICES_UNAVAILABLE:RuntimeError"),
                (ValueError("bad"), 400, "OSS_NOTICES_INVALID:ValueError"),
                (PermissionError("denied"), 403, "OSS_NOTICES_FORBIDDEN:PermissionError"),
            ]
            for exc, expected_code, expected_err in cases:
                with self.subTest(exc=type(exc).__name__):
                    with mock.patch.object(applier, "preview_oss_notices", side_effect=exc):
                        self.assertEqual(
                            applier.dispatch_oss_notices_post(studio, ws, "/api/autopilot/oss-notices/preview", {}),
                            (expected_code, {"error": expected_err}),
                        )
                    with mock.patch.object(applier, "apply_oss_notices", side_effect=exc):
                        self.assertEqual(
                            applier.dispatch_oss_notices_post(
                                studio, ws, "/api/autopilot/oss-notices/apply", {"ticket_id": "t1", "expected_bases": {}}
                            ),
                            (expected_code, {"error": expected_err}),
                        )
            # Non-dict manifest entry rejected fail-closed
            stage_dir = ws / ".nomos42_data" / "autopilot" / "oss_notices_staged"
            stage_dir.mkdir(parents=True)
            (stage_dir / "manifest.json").write_text(json.dumps({"entries": ["bad"]}), encoding="utf-8")
            self.assertIsNone(applier._load_staged_manifest(ws))
            # Non-existent or file workspace rejected before locking
            missing = ws / "does_not_exist"
            with self.assertRaisesRegex(ValueError, "WORKSPACE_NOT_DIRECTORY"):
                applier.preview_oss_notices(missing)
            self.assertFalse(missing.exists())
            f_ws = ws / "not_a_dir"
            f_ws.write_text("x", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "WORKSPACE_NOT_DIRECTORY"):
                applier._status_readonly(f_ws)

    def test_cli_run_notices_rejects_symlink_workspace_and_checks_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real_ws = Path(tmp) / "real"
            real_ws.mkdir()
            link_ws = Path(tmp) / "link"
            link_ws.symlink_to(real_ws)
            out = io.StringIO()
            with mock.patch("sys.stdout", out):
                rc = applier.cli_run_notices(["status", "--workspace", str(link_ws)])
            self.assertEqual(rc, 2)
            self.assertIn("PermissionError", json.loads(out.getvalue())["error"])
        src = (ROOT / "apps/autopilot/oss_notice_applier.py").read_text(encoding="utf-8")
        self.assertIn("verify_no_symlink_ancestors(ws / trel, boundary=ws)", src)

    def test_covenant_reexports_guards_and_route_error_mapping(self) -> None:
        self.assertIs(routes.load_covenant_status, covenant_store.load_covenant_status)
        self.assertIs(routes.resolve_existing_fim_key_path, covenant_store.resolve_existing_fim_key_path)
        self.assertLessEqual(len((ROOT / "apps/command_center/autopilot_detail_routes.py").read_text(encoding="utf-8").splitlines()), 350)

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            studio = _FakeStudio(ws)
            # Symlinked governance/ and non-dict covenant JSON fail closed
            outside = ws / "outside"
            outside.mkdir()
            sym_ws = ws / "sym_ws"
            sym_ws.mkdir()
            (sym_ws / "governance").symlink_to(outside)
            self.assertEqual(covenant_store.check_tier_downgrade_guard(sym_ws, "skip", ""), "COVENANT_UNREADABLE")
            gov = ws / "governance"
            gov.mkdir()
            (gov / "HUMAN_AI_COMPLIANCE_COVENANT.json").write_text("[]", encoding="utf-8")
            self.assertEqual(covenant_store.check_tier_downgrade_guard(ws, "skip", ""), "COVENANT_UNREADABLE")

            for exc, expected_code, expected_err in (
                (FileLockTimeout("busy"), 503, "DRAFTS_LOCK_TIMEOUT"),
                (PermissionError("no"), 403, "DRAFTS_FORBIDDEN"),
                (ValueError("bad"), 409, "DRAFTS_UNAVAILABLE"),
                (OSError("io"), 503, "DRAFTS_UNAVAILABLE"),
            ):
                with mock.patch.object(routes, "studio_binder", side_effect=exc):
                    code, body = routes.dispatch_autopilot_detail_post(studio, "/api/autopilot/apply-fixes", {})
                self.assertEqual((code, body["error"]), (expected_code, expected_err))

            for exc, expected_code, expected_err in (
                (FileLockTimeout("busy"), 503, "FOLDER_LOCK_TIMEOUT"),
                (PermissionError("no"), 403, "FOLDER_FORBIDDEN"),
                (ValueError("bad"), 400, "FOLDER_UNAVAILABLE"),
                (OSError("io"), 503, "FOLDER_UNAVAILABLE"),
            ):
                with mock.patch.object(routes, "check_scan_folders", side_effect=exc):
                    with mock.patch.object(routes, "normalize_selected_folders", return_value=["site/"]):
                        code, body = routes.dispatch_autopilot_detail_post(
                            studio, "/api/autopilot/check-folder", {"folder": "site"}
                        )
                self.assertEqual((code, body["error"]), (expected_code, expected_err))

            with mock.patch.object(routes, "binder_synthesis_lock", side_effect=FileLockTimeout("busy")):
                c_cpu, b_cpu = routes.dispatch_autopilot_detail_post(
                    studio, "/api/autopilot/cpu-mode", {"cpu_mode": "balanced"}
                )
            self.assertEqual((c_cpu, b_cpu["error"]), (503, "CPU_MODE_LOCK_TIMEOUT:FileLockTimeout"))

            with mock.patch.object(routes, "studio_binder", side_effect=FileLockTimeout("busy")):
                c_del, b_del = routes.dispatch_autopilot_detail_get(studio, "/api/autopilot/deliverable", {"id": ["x"]})
                c_af, b_af = routes.dispatch_autopilot_detail_post(studio, "/api/autopilot/apply-fix", {"id": "x"})
            self.assertEqual((c_del, b_del["error"]), (503, "BINDER_LOCK_TIMEOUT:FileLockTimeout"))
            self.assertEqual((c_af, b_af["error"]), (503, "APPLY_FIX_LOCK_TIMEOUT:FileLockTimeout"))

    def test_macos_bundle_hardening_flags_timeout_and_symlinks(self) -> None:
        self.assertEqual(mac_bundle.PNG_MAGIC, b"\x89PNG\r\n\x1a\n")
        src = (ROOT / "scripts/build_macos_app_bundle.py").read_text(encoding="utf-8")
        self.assertIn('_write_regular_asset(contents_dir / "Info.plist", plist_bytes)', src)
        self.assertIn('_write_regular_asset(contents_dir / "PkgInfo", b"APPL????")', src)

        with tempfile.TemporaryDirectory() as tmp:
            real_parent = Path(tmp) / "real"
            real_parent.mkdir()
            sym_parent = Path(tmp) / "sym"
            sym_parent.symlink_to(real_parent)
            with self.assertRaisesRegex(ValueError, "SYMLINK_ICONS_DIR_REJECTED"):
                mac_bundle.build_tauri_icon_set(sym_parent / "icons")
            with self.assertRaisesRegex(ValueError, "CONFLICTING_COMPILE_FLAGS"):
                mac_bundle.build_macos_verifier_app_bundle(real_parent / "dist", compile_binary=False, require_compiled=True)
            with self.assertRaisesRegex(ValueError, "SYMLINK_WORKSPACE_REJECTED"):
                mac_bundle.build_macos_verifier_app_bundle(real_parent / "dist", compile_binary=False, workspace_root=sym_parent)

            # --tauri-icons honors --output-dir
            icon_out = real_parent / "custom_icons"
            out_buf = io.StringIO()
            with mock.patch("sys.stdout", out_buf):
                rc_ic = mac_bundle.cli_build_macos_app(["--tauri-icons", "--output-dir", str(icon_out)])
            self.assertEqual(rc_ic, 0)
            self.assertTrue((icon_out / "icon.icns").is_file())

            # TimeoutExpired wrapped as JSON exit 2
            err_buf = io.StringIO()
            with mock.patch("sys.stderr", err_buf), mock.patch.object(
                mac_bundle.subprocess, "run", side_effect=subprocess.TimeoutExpired(["swiftc"], 90)
            ):
                if sys.platform == "darwin" and Path("/usr/bin/swiftc").is_file():
                    rc_to = mac_bundle.cli_build_macos_app(["--output-dir", str(real_parent / "to_out")])
                    self.assertEqual(rc_to, 2)
                    self.assertEqual(json.loads(err_buf.getvalue()), {"error": "SWIFTC_COMPILATION_TIMEOUT"})
                    self.assertFalse((real_parent / "to_out" / "CompliAheadVerifier.app").exists())

    def test_macos_bundle_fail_closed_when_swiftc_or_codesign_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "dist"
            orig_is_file = Path.is_file

            def fake_no_swiftc(self_path: Path) -> bool:
                return False if str(self_path) == "/usr/bin/swiftc" else orig_is_file(self_path)

            with mock.patch.object(Path, "is_file", fake_no_swiftc):
                with self.assertRaisesRegex(RuntimeError, "SWIFTC_UNAVAILABLE"):
                    mac_bundle.build_macos_verifier_app_bundle(out_dir, compile_binary=True, require_compiled=True)

            if sys.platform == "darwin" and Path("/usr/bin/swiftc").is_file():
                def fake_no_codesign(self_path: Path) -> bool:
                    return False if str(self_path) == "/usr/bin/codesign" else orig_is_file(self_path)

                with mock.patch.object(Path, "is_file", fake_no_codesign):
                    with self.assertRaisesRegex(RuntimeError, "CODESIGN_UNAVAILABLE"):
                        mac_bundle.build_macos_verifier_app_bundle(out_dir, compile_binary=True)

    def test_vscode_bootstrap_and_firefox_manifest_hygiene(self) -> None:
        pkg = json.loads((ROOT / "platforms/vscode_extension/package.json").read_text(encoding="utf-8"))
        for cmd in pkg["contributes"]["commands"]:
            self.assertNotIn("unfailing", cmd["title"].lower())
        for rel in (
            "bootstrap/installer_templates.py",
            "bootstrap/__init__.py",
            "bootstrap/publish_gate.py",
            "bootstrap/questionnaire_catalog.json",
        ):
            self.assertNotIn("unfailing", (ROOT / rel).read_text(encoding="utf-8").lower(), rel)
        ff = json.loads((ROOT / "platforms/browser_extension/manifest.firefox.json").read_text(encoding="utf-8"))
        self.assertEqual(ff["browser_specific_settings"]["gecko"]["strict_min_version"], "140.0")
        self.assertEqual(ff["browser_specific_settings"]["gecko_android"]["strict_min_version"], "142.0")

    def test_browser_ext_redteam_behaviors_under_node(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")
        js = r"""
const assert = require("assert");
const crypto = require("crypto");
const dir = process.argv[1];
const page = require(dir + "/page_mse_canvas_interceptor.js");
const hook = require(dir + "/content_mse_canvas_hook.js");
const sw = require(dir + "/service_worker.js");
const popup = require(dir + "/popup.js");

class FakeCanvas {
  toBlob(cb) { if (typeof cb !== "function") throw new TypeError("cb required"); cb(null); }
  toDataURL() { return "data:image/png;base64," + Buffer.from("abc").toString("base64"); }
}
class FakeOffscreen { convertToBlob() { return Promise.resolve({ size: 0, arrayBuffer: async () => new ArrayBuffer(0) }); } }
class FakeSB { appendBuffer() {} }
const posted = [];
const win = {
  location: { protocol: "https:", origin: "https://elevenlabs.io" },
  crypto: { subtle: { digest: async (_a, b) => crypto.createHash("sha256").update(Buffer.from(b)).digest() } },
  postMessage: (m, o) => posted.push([m, o]),
  HTMLCanvasElement: FakeCanvas,
  OffscreenCanvas: FakeOffscreen,
  SourceBuffer: FakeSB,
};
assert.ok(page.installMainWorldPlane1Interceptor(win));
assert.throws(() => new win.HTMLCanvasElement.prototype.toBlob(), TypeError);
assert.throws(() => new win.OffscreenCanvas.prototype.convertToBlob(), TypeError);
assert.throws(() => new win.SourceBuffer.prototype.appendBuffer(), TypeError);
assert.throws(() => new FakeCanvas().toBlob(null), TypeError);
const c = new FakeCanvas();
assert.ok(c.toDataURL().startsWith("data:image/png;base64,"));
// SharedArrayBuffer sample copy safety
if (typeof SharedArrayBuffer !== "undefined") {
  const sab = new SharedArrayBuffer(70000);
  new Uint8Array(sab).fill(7);
  new FakeSB().appendBuffer(new Uint8Array(sab));
}
// content_mse_canvas_hook: normal page postMessage traffic does not starve bucket
const sent = [];
globalThis.chrome = { runtime: { sendMessage(m) { sent.push(m); return Promise.resolve(); } } };
const hwin = { listeners: {}, location: { protocol: "https:", origin: "https://suno.com" }, addEventListener(t, f) { this.listeners[t] = f; } };
hook.installPlane1Hooks(hwin, { maxEventsPerSec: 2, nowFn: () => 1000 });
for (let i = 0; i < 50; i++) hwin.listeners.message({ source: hwin, origin: "https://suno.com", isTrusted: true, data: { app: "noise" } });
hwin.listeners.message({ source: hwin, origin: "https://suno.com", isTrusted: true, data: { __compliahead_plane1__: true, event_type: "CANVAS_TO_DATA_URL", sha256_hex: "aa".repeat(32), byte_length: 3 } });
assert.strictEqual(sent.length, 1);
assert.strictEqual(sent[0].event_type, "CANVAS_TO_DATA_URL");
// service_worker: http URL with https studio referrer must NOT misattribute; clock rollback resets bucket
assert.strictEqual(sw.classifyDownloadStudio({ url: "http://insecure.example/f", referrer: "https://suno.com/" }), "");
assert.strictEqual(sw.checkSenderRateLimit("clk", 9000, 1), true);
assert.strictEqual(sw.checkSenderRateLimit("clk", 9100, 1), false);
assert.strictEqual(sw.checkSenderRateLimit("clk", 8000, 1), true);
// popup: behavioral input/change studio port test
(async () => {
  const els = {}, store = { nomos42_plane1_receipts: [], compliahead_studio_port: 8432 };
  const mk = () => ({ value: "", textContent: "", href: "", on: {}, hidden: false,
    addEventListener(t, fn) { this.on[t] = fn; }, setAttribute(k, v) { this[k] = v; }, querySelectorAll() { return []; },
    querySelector() { return null; }, focus() {}, remove() {}, click() {}, classList: { toggle: () => false },
    children: [], get firstChild() { return null; }, appendChild() {}, removeChild() {} });
  globalThis.chrome = { storage: { local: { async get(d) { return { ...d, ...store }; }, async set(o) { Object.assign(store, o); } } } };
  await popup.initPopupUi({ body: mk(), createElement: mk, getElementById: (id) => (els[id] = els[id] || mk()) });
  els.extStudioPort.value = "18432";
  els.extStudioPort.on.input();
  assert.strictEqual(els.openStagedFixes.href, "http://localhost:18432/?view=organizer");
  assert.strictEqual(els.openOsLayerGuardian.href, "http://localhost:18432/os-layer");
  els.extStudioPort.value = "80";
  await els.extStudioPort.on.change();
  assert.strictEqual(els.extStudioPort.value, "8432");
  assert.strictEqual(store.compliahead_studio_port, 8432);
  await new Promise((r) => setTimeout(r, 80));
  assert.ok(posted.some(([m]) => m.event_type === "CANVAS_TO_DATA_URL" && m.byte_length === 3), "toDataURL receipt posted");
  console.log("REDTEAM_EXT_OK");
})().catch((e) => { console.error(e.stack); process.exit(1); });
"""
        proc = subprocess.run(
            [node, "-e", js, str(ROOT / "platforms/browser_extension")],
            capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("REDTEAM_EXT_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
