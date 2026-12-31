#!/usr/bin/env python3
"""Regression tests for v23.17.1 adversarial hardening and structural refactors."""

from __future__ import annotations

import io
import json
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
    def test_oss_notices_post_maps_lock_io_value_permission_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            studio = _FakeStudio(Path(tmp))
            cases = [
                (FileLockTimeout("busy"), 503, "OSS_NOTICES_LOCK_TIMEOUT:FileLockTimeout"),
                (OSError("disk"), 503, "OSS_NOTICES_UNAVAILABLE:OSError"),
                (ValueError("bad"), 400, "OSS_NOTICES_INVALID:ValueError"),
                (PermissionError("denied"), 403, "OSS_NOTICES_FORBIDDEN:PermissionError"),
            ]
            for exc, expected_code, expected_err in cases:
                with self.subTest(exc=type(exc).__name__):
                    with mock.patch.object(applier, "preview_oss_notices", side_effect=exc):
                        code, body = applier.dispatch_oss_notices_post(
                            studio, Path(tmp), "/api/autopilot/oss-notices/preview", {}
                        )
                    self.assertEqual(code, expected_code)
                    self.assertEqual(body["error"], expected_err)
                    with mock.patch.object(applier, "apply_oss_notices", side_effect=exc):
                        code2, body2 = applier.dispatch_oss_notices_post(
                            studio,
                            Path(tmp),
                            "/api/autopilot/oss-notices/apply",
                            {"ticket_id": "tkt-1", "expected_bases": {}},
                        )
                    self.assertEqual(code2, expected_code)
                    self.assertEqual(body2["error"], expected_err)

    def test_cli_run_notices_rejects_symlink_workspace_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real_ws = Path(tmp) / "real"
            real_ws.mkdir()
            link_ws = Path(tmp) / "link"
            link_ws.symlink_to(real_ws)
            out = io.StringIO()
            with mock.patch("sys.stdout", out):
                rc = applier.cli_run_notices(["status", "--workspace", str(link_ws)])
            self.assertEqual(rc, 2)
            payload = json.loads(out.getvalue())
            self.assertIn("PermissionError", payload["error"])

    def test_rollback_unlink_verifies_no_symlink_ancestors(self) -> None:
        src = (ROOT / "apps/autopilot/oss_notice_applier.py").read_text(encoding="utf-8")
        self.assertIn("verify_no_symlink_ancestors(ws / trel, boundary=ws)", src)

    def test_covenant_reexports_and_route_error_mapping(self) -> None:
        self.assertIs(routes.load_covenant_status, covenant_store.load_covenant_status)
        self.assertIs(routes.resolve_existing_fim_key_path, covenant_store.resolve_existing_fim_key_path)
        self.assertIs(routes._unsigned_covenant, covenant_store._unsigned_covenant)
        loc = len((ROOT / "apps/command_center/autopilot_detail_routes.py").read_text(encoding="utf-8").splitlines())
        self.assertLessEqual(loc, 350)

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            studio = _FakeStudio(ws)
            for exc, expected_code, expected_err in (
                (FileLockTimeout("busy"), 503, "DRAFTS_LOCK_TIMEOUT"),
                (PermissionError("no"), 403, "DRAFTS_FORBIDDEN"),
                (ValueError("bad"), 409, "DRAFTS_UNAVAILABLE"),
                (OSError("io"), 409, "DRAFTS_UNAVAILABLE"),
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

    def test_macos_bundle_symlink_ancestor_and_cli_runtime_error_json(self) -> None:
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

            err_buf = io.StringIO()
            with mock.patch("sys.stderr", err_buf), mock.patch.object(
                mac_bundle, "build_macos_verifier_app_bundle", side_effect=RuntimeError("SWIFTC_UNAVAILABLE")
            ):
                rc = mac_bundle.cli_build_macos_app(["--require-compiled", "--output-dir", str(real_parent / "out")])
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(err_buf.getvalue()), {"error": "SWIFTC_UNAVAILABLE"})

            err_buf2 = io.StringIO()
            with mock.patch("sys.stderr", err_buf2), mock.patch.object(
                mac_bundle, "build_tauri_icon_set", side_effect=OSError("readonly")
            ):
                rc2 = mac_bundle.cli_build_macos_app(["--tauri-icons"])
            self.assertEqual(rc2, 2)
            self.assertEqual(json.loads(err_buf2.getvalue()), {"error": "readonly"})

    def test_macos_bundle_fail_closed_when_swiftc_or_codesign_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "dist"
            orig_is_file = Path.is_file

            def fake_no_swiftc(self_path: Path) -> bool:
                if str(self_path) == "/usr/bin/swiftc":
                    return False
                return orig_is_file(self_path)

            with mock.patch.object(Path, "is_file", fake_no_swiftc):
                with self.assertRaisesRegex(RuntimeError, "SWIFTC_UNAVAILABLE"):
                    mac_bundle.build_macos_verifier_app_bundle(out_dir, compile_binary=True, require_compiled=True)

            if sys.platform == "darwin" and Path("/usr/bin/swiftc").is_file():
                def fake_no_codesign(self_path: Path) -> bool:
                    if str(self_path) == "/usr/bin/codesign":
                        return False
                    return orig_is_file(self_path)

                with mock.patch.object(Path, "is_file", fake_no_codesign):
                    with self.assertRaisesRegex(RuntimeError, "CODESIGN_UNAVAILABLE"):
                        mac_bundle.build_macos_verifier_app_bundle(out_dir, compile_binary=True)

    def test_vscode_and_bootstrap_drop_unfailing_label(self) -> None:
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

    def test_browser_ext_wrappers_non_constructible_and_port_input_updates_links(self) -> None:
        import shutil
        import subprocess

        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")
        js = r"""
const assert = require("assert");
const path = process.argv[1];
const page = require(path + "/page_mse_canvas_interceptor.js");
class FakeCanvas { toBlob(cb) { cb(null); } }
class FakeOffscreen { convertToBlob() { return Promise.resolve(null); } }
class FakeSB { appendBuffer() {} }
const win = {
  location: { protocol: "https:", origin: "https://elevenlabs.io" },
  postMessage() {},
  HTMLCanvasElement: FakeCanvas,
  OffscreenCanvas: FakeOffscreen,
  SourceBuffer: FakeSB,
};
assert.ok(page.installMainWorldPlane1Interceptor(win));
assert.throws(() => new win.HTMLCanvasElement.prototype.toBlob(), TypeError);
assert.throws(() => new win.OffscreenCanvas.prototype.convertToBlob(), TypeError);
assert.throws(() => new win.SourceBuffer.prototype.appendBuffer(), TypeError);
const popupSrc = require("fs").readFileSync(path + "/popup.js", "utf8");
assert.ok(popupSrc.includes('addEventListener("input"'));
console.log("EXT_HARDENING_OK");
"""
        proc = subprocess.run(
            [node, "-e", js, str(ROOT / "platforms/browser_extension")],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("EXT_HARDENING_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
