"""Desktop packaging, platform selection and launch checks."""
import ast
from contextlib import contextmanager
import json
from pathlib import Path
import re
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from apps.desktop_shell import updater_manifest_builder as builder, updater_verifier as updater
from scripts import check_desktop_launch as launch

DESKTOP = ROOT / "apps/desktop_shell"
TAURI = DESKTOP / "src-tauri"


class DesktopCompatibility(unittest.TestCase):
    def test_platform_contract(self):
        expected = {"darwin-aarch64", "darwin-x86_64", "windows-x86_64", "linux-x86_64"}
        self.assertEqual(set(updater.SUPPORTED_PLATFORMS), expected)
        self.assertIs(builder.BUILD_TARGETS, updater.SUPPORTED_PLATFORMS)
        for target in expected:
            self.assertEqual(updater._require_platform(target), target)
        for os_name in ("darwin", "linux", "windows"):
            for cpu in ("armv7", "i686", "aarch64", "x86_64"):
                key = f"{os_name}-{cpu}"
                if key not in expected:
                    with self.subTest(target=key), self.assertRaises(updater.UpdaterVerificationError):
                        updater._require_platform(key)

    def test_unsupported_extra_target_is_refused_before_signing_or_verifying(self):
        artifacts = dict.fromkeys(("darwin-aarch64", "windows-armv7"), ("https://example.org/app", b"app"))
        signer = Mock()
        with self.assertRaisesRegex(updater.UpdaterVerificationError, "UPDATER_PLATFORM_INVALID"):
            updater.build_latest_json("2.0.0", "2026-12-23T00:00:00Z", "", artifacts, signer)
        signer.assert_not_called()
        manifest = json.dumps({"version": "2.0.0", "platforms": dict.fromkeys(artifacts, {})})
        with self.assertRaisesRegex(updater.UpdaterVerificationError, "UPDATER_PLATFORM_INVALID"):
            updater.verify_update_manifest(manifest, "darwin-aarch64", "1.0.0", {})

    def test_transparent_popover_has_matching_build_features(self):
        features = tomllib.loads((TAURI / "Cargo.toml").read_text(encoding="utf-8"))["dependencies"]["tauri"]["features"]
        self.assertTrue({"tray-icon", "image-png", "macos-private-api"}.issubset(features))
        for directory in (TAURI, DESKTOP):
            app = json.loads((directory / "tauri.conf.json").read_bytes())["app"]
            self.assertIs(app["macOSPrivateApi"], True)
            windows = {w["label"]: w["transparent"] for w in app["windows"]}
            self.assertIs(windows["compliahead-os-popover"], True)
            self.assertIs(windows["compliahead-studio"], False)

    @staticmethod
    def _workflow_job(workflow: str, job: str) -> str:
        text = (ROOT / f".github/workflows/compliahead-{workflow}.yml").read_text(encoding="utf-8")
        return re.split(r"^  [\w-]+:", text.split(f"  {job}:\n", 1)[1], flags=re.M)[0]

    def test_both_matrices_require_locked_tests_and_launch_before_bundle(self):
        for workflow, job in (("ci", "desktop-compatibility"), ("release", "build-tauri-desktop-bundles")):
            body = self._workflow_job(workflow, job)
            self.assertIn("os: [macos-latest, ubuntu-24.04, windows-latest]", body)
            self.assertIn("persist-credentials: false", body)
            self.assertNotIn("continue-on-error", body)
            self.assertRegex(body, r"(?m)^        run: cargo test --locked$")
            probe = body.index("scripts/check_desktop_launch.py")
            self.assertLess(body.index("scripts/stage_tauri_runtime.py"), probe)
            self.assertLess(body.index("cargo test --locked"), probe)
            if workflow == "release":
                self.assertLess(probe, body.index("cargo tauri build"))
            else:
                self.assertNotIn("upload-artifact", body)

    def test_ci_serializes_macos_jobs_without_dropping_matrix_entries(self):
        desktop = self._workflow_job("ci", "desktop-compatibility")
        posix = self._workflow_job("ci", "sovereign-posix-cleanroom-matrix")
        posix_header = posix.split("\n    steps:\n", 1)[0]
        self.assertRegex(desktop, r"(?m)^      matrix:\n        os: \[macos-latest, ubuntu-24\.04, windows-latest\]\s*$")
        self.assertRegex(posix_header, r"(?m)^      matrix:\n        os: \[ubuntu-latest, macos-latest\]\s*$")
        self.assertRegex(posix_header, r"(?m)^    needs:\s*(\[desktop-compatibility\]|desktop-compatibility)\s*$")
        self.assertRegex(posix_header, r"(?m)^    if:\s*\$\{\{\s*!cancelled\(\)\s*\}\}\s*$")
        self.assertIn("Free runner disk space above 25 GiB circuit breaker (Linux)", desktop)
        self.assertLess(desktop.index("Free runner disk space"), desktop.index("Install Linux desktop dependencies"))

    def test_windows_helper_pins_parents_and_checks_each_directory(self):
        source = (TAURI / "src/windows_workspace.rs").read_text(encoding="utf-8")
        helper = source.split('const WORKSPACE: &str = r#"', 1)[1].split('"#;', 1)[0]
        for path in re.findall(r'include_str!\("([^"]+)"\)', source):
            self.assertEqual((TAURI / "src" / path).resolve(), ROOT / "bootstrap/windows_access.py")
        ast.parse((ROOT / "bootstrap/windows_access.py").read_text(encoding="utf-8") + "\n" + helper)
        events = []

        @contextmanager
        def pin(path, private=None):
            events.append(("pin", path, private))
            yield
            events.append(("close", path))

        scope = {"pin": pin, "make_directory": lambda p: events.append(("create", p)), "Path": Path}
        exec(helper, scope)
        base = ROOT / "Local"
        target = base / "CompliAhead/workspace"
        prepare = scope["prepare_private"]
        with self.assertRaises(PermissionError):
            prepare(base, base / "other")
        self.assertEqual(events, [])
        prepare(base, target)
        expected = [("pin", p, None) for p in reversed(base.parents)]
        expected += [("pin", base, False), ("create", target.parent), ("pin", target.parent, False),
                     ("create", target), ("pin", target, True)]
        self.assertEqual(events[:len(expected)], expected)
        self.assertEqual(events[len(expected):], [("close", p) for p in (target, *target.parents)])
        events.clear()
        scope["pin"] = Mock(side_effect=PermissionError)
        with self.assertRaises(PermissionError):
            prepare(base, target)
        self.assertFalse(events)

    def test_launch_rejects_an_unrelated_response(self):
        ready = {"status": "LISTENING", "launch_nonce": "fixture-a"}
        meta = {"rp_id": "localhost", "csrf_token": "fixture", "launch_nonce": "fixture-a"}
        launch.check_metadata(ready, meta)
        for edit in ({"rp_id": "example.org"}, {"launch_nonce": "fixture-b"}, {"csrf_token": ""}):
            with self.assertRaises(RuntimeError):
                launch.check_metadata(ready, {**meta, **edit})
        with self.assertRaises(RuntimeError):
            launch.check_metadata({"status": "LISTENING"}, {})

    def test_launch_requires_intact_runtime(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(launch, "launch") as run:
            runtime = Path(directory) / "compliahead_runtime"
            runtime.mkdir()
            with self.assertRaises(ValueError):
                launch.verify(runtime)
            run.assert_not_called()
            with patch.object(launch, "verify_staged_runtime", side_effect=[
                {"ok": True, "tree_sha256": "before"}, {"ok": True, "tree_sha256": "after"}
            ]), self.assertRaises(RuntimeError):
                launch.verify(runtime)
