"""V1 Wave 6 Lane 4: autopilot OS-registration guard, CLI `--workspace` / `--target` flags, signing executor, warm cargo.
Conformity: NOT CLAIMED. Host login-service directories are never written: `Path.home` and `subprocess.run` are mocked."""

from __future__ import annotations

import hashlib, io, json, os, plistlib, subprocess, sys, tempfile, unittest  # noqa: E401
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.autopilot import os_service  # noqa: E402
from apps.autopilot.service_manifests import render_os_service_manifests  # noqa: E402
from bootstrap.cli_main import build_parser  # noqa: E402
from scripts import execute_signing_plan as esp  # noqa: E402
from tests.test_v1_wave2_lane2_desktop_and_companions import warm_cargo_target  # noqa: E402

inferred_anger_or_yelling: bool = False

PY = sys.executable
PUSH = "git push"  # data for publish-check; nothing is pushed
BLOCKED = "EPHEMERAL_OR_DISABLED_OS_REGISTRATION_BLOCKED"
NON_TEMP_DIR, NON_TEMP_CLI = (Path(os.environ.get("SystemRoot", r"C:\Windows")), Path(sys.executable)) if sys.platform == "win32" else (Path("/usr/bin"), Path("/usr/bin/true"))
OWNED_CAPS = {
    "bootstrap/cli_subcommands.py": 380, "apps/autopilot/os_service.py": 360, "apps/autopilot/service_manifests.py": 260,
    "scripts/execute_signing_plan.py": 320, "tests/test_v1_wave2_lane2_desktop_and_companions.py": 380,
    "tests/test_v1_w6_lane4_autopilot_guard_and_signing_exec.py": 380,
}


def _env_without_disable() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k != "COMPLIAHEAD_DISABLE_OS_REGISTER"}


def _run_cli(argv: list[str]) -> tuple[int, dict[str, Any]]:
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = os_service.cli_run_autopilot(argv)
    return rc, json.loads(buf.getvalue())


class TestOwnedFilesShape(unittest.TestCase):
    def test_loc_caps_regular_files_and_posture(self) -> None:
        for rel, cap in OWNED_CAPS.items():
            p = ROOT / rel
            st = os.lstat(p)
            self.assertFalse(p.is_symlink(), rel)
            self.assertEqual(st.st_nlink, 1, rel)
            self.assertLessEqual(len(p.read_text(encoding="utf-8").splitlines()), cap, rel)
            if rel.endswith(".py") and not rel.startswith("tests/"):
                self.assertIn("inferred_anger_or_yelling: bool = False", p.read_text(encoding="utf-8"), rel)


class TestCliWorkspaceAndTargetFlags(unittest.TestCase):
    def test_autopilot_status_accepts_workspace_flag_via_real_cli(self) -> None:
        with tempfile.TemporaryDirectory() as ws:
            env = {**os.environ, "COMPLIAHEAD_DISABLE_OS_REGISTER": "1", "HOME": ws}  # no real-home probes
            proc = subprocess.run([PY, "-I", str(ROOT / "compliahead"), "autopilot", "status", "--workspace", ws],
                                  capture_output=True, text=True, env=env, timeout=120, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
            self.assertIn(os.path.realpath(ws), json.loads(proc.stdout)["watched_roots"])
            bad = subprocess.run([PY, "-I", str(ROOT / "compliahead"), "autopilot", "status", "--no-such-flag", ws],
                                 capture_output=True, text=True, env=env, timeout=120, check=False)
            self.assertEqual(bad.returncode, 2)  # argparse still rejects unknown flags

    def test_autopilot_workspace_is_forwarded_and_manifest_daemon_argv_parses(self) -> None:
        captured: list[list[str]] = []
        with mock.patch.object(os_service, "cli_run_autopilot", side_effect=lambda argv: captured.append(argv) or 0):
            a = build_parser().parse_args(["autopilot", "daemon", "--workspace", "/srv/ws-x", "--cpu-mode", "balanced"])
            self.assertEqual(a.func(a), 0)
            b = build_parser().parse_args(["autopilot", "status"])
            b.func(b)
        self.assertEqual(captured[0][captured[0].index("--workspace") + 1], "/srv/ws-x")
        self.assertNotEqual(captured[1][captured[1].index("--workspace") + 1], "")
        with tempfile.TemporaryDirectory() as ws:
            plist = plistlib.loads(render_os_service_manifests(Path(ws))["macos_launchagent_plist"].encode("utf-8"))
            argv = plist["ProgramArguments"]
            parsed = build_parser().parse_args(argv[argv.index("autopilot"):])
            self.assertEqual((parsed.ap_action, parsed.workspace), ("daemon", os.path.realpath(ws)))

    def test_publish_check_positional_and_target_flag_resolve_identically(self) -> None:
        seen: list[tuple[str, str]] = []
        import bootstrap.publish_gate as gate

        with mock.patch.object(gate, "cli_check_publish", side_effect=lambda w, c: seen.append((w, c)) or 0):
            for argv in (["publish-check", PUSH], ["publish-check", "--target", PUSH], ["publish-check"],
                         ["publish-check", "--command", "npm publish", "--target", PUSH]):
                a = build_parser().parse_args(argv)
                a.func(a)
        self.assertEqual([c for _, c in seen], [PUSH, PUSH, PUSH, "npm publish"])

    def test_publish_check_real_cli_both_forms_same_verdict(self) -> None:
        with tempfile.TemporaryDirectory() as ws:
            outs = []
            for form in ([PUSH], ["--target", PUSH]):
                proc = subprocess.run([PY, "-I", str(ROOT / "compliahead"), "publish-check", "--workspace", ws, *form],
                                      capture_output=True, text=True, timeout=120, check=False)
                doc = json.loads(proc.stdout or proc.stderr)
                outs.append((proc.returncode, doc["allowed"], sorted(doc["blocking_reasons"])))
        self.assertIn(outs[0][0], (0, 2))
        self.assertEqual(outs[0], outs[1])


class TestOsRegistrationGuard(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.home = self.base / "fake_home"
        self.home.mkdir()
        self.ws = self.base / "ws"
        self.ws.mkdir()
        self.run_mock = mock.MagicMock(return_value=SimpleNamespace(returncode=0))
        self._patches = [mock.patch.object(Path, "home", return_value=self.home),
                         mock.patch.object(os_service.subprocess, "run", self.run_mock)]
        for p in self._patches:
            p.start()

    def tearDown(self) -> None:
        for p in self._patches:
            p.stop()
        self._tmp.cleanup()

    def _assert_host_untouched(self) -> None:
        self.run_mock.assert_not_called()
        self.assertEqual(list(self.home.iterdir()), [])

    def test_disable_env_blocks_independently_of_paths(self) -> None:
        with mock.patch.dict(os.environ, {"COMPLIAHEAD_DISABLE_OS_REGISTER": " 1 "}):
            with self.assertRaisesRegex(PermissionError, f"{BLOCKED}: OS_REGISTER_DISABLED"):  # W6 merge: reason codes follow #3's live os_service (EPHEMERAL_{WORKSPACE,CODE}_PATH, OS_REGISTER_DISABLED)
                os_service.assert_os_registration_permitted(NON_TEMP_DIR, cli_path=NON_TEMP_CLI)
        with mock.patch.dict(os.environ, {"COMPLIAHEAD_DISABLE_OS_REGISTER": "0"}):
            os_service.assert_os_registration_permitted(NON_TEMP_DIR, cli_path=NON_TEMP_CLI)  # positive: permitted
        with mock.patch.dict(os.environ, _env_without_disable(), clear=True):
            os_service.assert_os_registration_permitted(NON_TEMP_DIR, cli_path=NON_TEMP_CLI)
        self._assert_host_untouched()

    def test_tmp_and_var_folders_paths_block_independently(self) -> None:
        with mock.patch.dict(os.environ, _env_without_disable(), clear=True):
            tmp_ws = Path(tempfile.mkdtemp(dir="/tmp" if sys.platform != "win32" else None))
            try:
                with self.assertRaisesRegex(PermissionError, f"{BLOCKED}: EPHEMERAL_WORKSPACE_PATH"):  # W6 merge: reason codes follow #3's live os_service (EPHEMERAL_{WORKSPACE,CODE}_PATH, OS_REGISTER_DISABLED)
                    os_service.assert_os_registration_permitted(tmp_ws, cli_path=NON_TEMP_CLI)
            finally:
                tmp_ws.rmdir()
            for cli in ("/var/folders/zz/compliahead", "/private/var/folders/zz/compliahead", "/tmp/x/compliahead"):
                with self.assertRaisesRegex(PermissionError, "EPHEMERAL_CODE_PATH"):  # W6 merge: reason codes follow #3's live os_service (EPHEMERAL_{WORKSPACE,CODE}_PATH, OS_REGISTER_DISABLED)
                    os_service.assert_os_registration_permitted(NON_TEMP_DIR, cli_path=Path(cli))
            with self.assertRaisesRegex(PermissionError, "EPHEMERAL_WORKSPACE_PATH"):  # W6 merge: reason codes follow #3's live os_service (EPHEMERAL_{WORKSPACE,CODE}_PATH, OS_REGISTER_DISABLED)
                os_service.assert_os_registration_permitted(self.ws, cli_path=NON_TEMP_CLI)  # gettempdir() root
            if sys.platform == "darwin":  # case-insensitive APFS: case variants name the same temp directory
                tmp_ws.mkdir()
                for variant in (str(tmp_ws).replace("/tmp/", "/TMP/"), os.path.realpath(tmp_ws).upper()):
                    # W6 merge: #3's reason code names which path was ephemeral
                    self.assertIn("EPHEMERAL_WORKSPACE_PATH", os_service.os_registration_block_reason(Path(variant), NON_TEMP_CLI) or "", variant)
                tmp_ws.rmdir()
        self._assert_host_untouched()

    def test_symlink_or_missing_workspace_blocks(self) -> None:
        link = self.base / "ws_link"
        link.symlink_to(self.ws, target_is_directory=True)
        with mock.patch.dict(os.environ, _env_without_disable(), clear=True):
            for bad in (link, self.base / "missing", NON_TEMP_CLI):
                with self.assertRaisesRegex(PermissionError, "WORKSPACE_SYMLINK_OR_NOT_DIRECTORY"):
                    os_service.assert_os_registration_permitted(bad, cli_path=NON_TEMP_CLI)
        self._assert_host_untouched()

    def test_non_dry_install_temp_workspace_refused_and_missing_workspace_fails_closed_with_rc_2(self) -> None:
        # W6 merge: temp/disabled returns REFUSED_* (HTTP routes call install without catching PermissionError, #3 test
        # expects 200); a symlinked or missing workspace still raises before any write, so the CLI returns 2.
        missing = self.base / "missing"
        with mock.patch.dict(os.environ, _env_without_disable(), clear=True):
            st = os_service.install_persistent_os_services(self.ws, watch_scope="workspace_only", dry_os_register=False)
            rc, out = _run_cli(["install", "--workspace", str(missing), "--watch-scope", "workspace_only"])
            with self.assertRaises(PermissionError):
                os_service.install_persistent_os_services(missing, dry_os_register=False)
        self.assertEqual(st["os_registration_mode"], "REFUSED_EPHEMERAL_WORKSPACE_PATH")
        self.assertEqual(rc, 2)
        self.assertEqual(sorted(out), ["error", "ok"])
        self.assertFalse(out["ok"])
        self.assertTrue(out["error"].startswith(f"{BLOCKED}: WORKSPACE_SYMLINK_OR_NOT_DIRECTORY"))
        self.assertFalse(missing.exists())  # nothing written before the refusal
        self._assert_host_untouched()

    def test_uninstall_from_temp_workspace_leaves_host_agent_untouched(self) -> None:
        agent = self.home / "Library/LaunchAgents/org.compliahead.autopilot.plist"
        agent.parent.mkdir(parents=True)
        agent.write_text("host", encoding="utf-8")
        with mock.patch.dict(os.environ, _env_without_disable(), clear=True):
            st = os_service.uninstall_persistent_os_services(self.ws, dry_os_register=False)
        self.assertEqual(st["host_service_skipped"], "EPHEMERAL_WORKSPACE_PATH")  # W6 merge: reason codes follow #3's live os_service (EPHEMERAL_{WORKSPACE,CODE}_PATH, OS_REGISTER_DISABLED)
        self.assertEqual((agent.read_text(encoding="utf-8"), self.run_mock.call_count), ("host", 0))

    def test_dry_os_install_in_temp_workspace_still_allowed(self) -> None:
        with mock.patch.dict(os.environ, {"COMPLIAHEAD_DISABLE_OS_REGISTER": "1"}):
            st = os_service.install_persistent_os_services(self.ws, watch_scope="workspace_only", dry_os_register=True)
        self.assertEqual(st["os_registration_mode"], "DRY_RUN_VERIFIED")
        self.assertTrue((self.ws / ".nomos42_data/autopilot/services/org.compliahead.autopilot.plist").is_file())
        self._assert_host_untouched()

    def test_daemon_exits_cleanly_when_workspace_missing_or_symlink(self) -> None:
        link = self.base / "ws_link"
        link.symlink_to(self.ws, target_is_directory=True)
        for target in (self.base / "deleted_ws", link):
            rc, out = _run_cli(["daemon", "--workspace", str(target)])
            self.assertEqual((rc, out), (0, {"ok": False, "status": "WORKSPACE_MISSING_CLEAN_EXIT"}))
        worker = mock.MagicMock()
        worker.is_running.return_value = False
        import apps.autopilot.binder_organizer as bo

        with mock.patch.object(bo, "get_or_create_background_worker", return_value=worker) as factory:
            buf = io.StringIO()
            with redirect_stdout(buf):  # worker ended unexpectedly: rc 1 so launchd relaunches it
                self.assertEqual(os_service.cli_run_autopilot(["daemon", "--workspace", str(self.ws)]), 1)
            factory.assert_called_once()
            self.assertNotIn("WORKSPACE_MISSING_CLEAN_EXIT", buf.getvalue())
            worker.is_running.return_value = True
            with mock.patch.object(os_service.time, "sleep", side_effect=lambda _: self.ws.rmdir()), \
                 mock.patch.object(bo, "deregister_background_worker") as dereg:
                rc, out = _run_cli(["daemon", "--workspace", str(self.ws)])  # workspace removed mid-run
        self.assertEqual((rc, out["status"], dereg.call_count), (0, "WORKSPACE_MISSING_CLEAN_EXIT", 1))
        self._assert_host_untouched()

    def test_launch_agent_keepalive_on_failure_only(self) -> None:
        plist = plistlib.loads(render_os_service_manifests(self.ws)["macos_launchagent_plist"].encode("utf-8"))
        self.assertEqual(plist["KeepAlive"], {"SuccessfulExit": False})
        self.assertTrue(bool(plist["KeepAlive"]))
        self.assertEqual(plist["ThrottleInterval"], 30)


class TestExecuteSigningPlan(unittest.TestCase):
    def setUp(self) -> None:
        self.base = Path(os.path.realpath(self.enterContext(tempfile.TemporaryDirectory())), "release-dist")  # no /var link; RR6-07
        self.base.mkdir(mode=0o700); os.chmod(self.base, 0o700)
        self.enterContext(mock.patch.object(esp, "ARTIFACT_PARENT", self.base))
        self.artifact = self.base / "App.zip"
        self.artifact.write_bytes(b"artifact")
        self.runner = mock.MagicMock(return_value=SimpleNamespace(returncode=0))

    def _plan(self, steps: list[dict[str, Any]], name: str = "plan.json") -> Path:
        p = self.base / name
        p.write_text(json.dumps({"artifact_root": str(self.base), "steps": steps}), encoding="utf-8")
        return p

    def _valid_steps(self) -> list[dict[str, Any]]:
        return [{"argv": ["/usr/bin/codesign", "--verify", str(self.artifact)], "inputs": [str(self.artifact)]},
                {"argv": ["/usr/bin/xcrun", "stapler", "validate", str(self.artifact)], "inputs": ["App.zip"]}]

    def _call(self, argv: list[str], reader: Any = None) -> tuple[int, dict[str, Any]]:
        buf = io.StringIO()
        rc = esp.run(argv, tty_reader=reader, runner=self.runner, stream=buf)
        return rc, json.loads(buf.getvalue())

    def test_dry_run_reports_digest_and_runs_nothing(self) -> None:
        plan = self._plan(self._valid_steps())
        rc, out = self._call(["--plan-json", str(plan), "--dry-run"])
        sha = hashlib.sha256(plan.read_bytes()).hexdigest()
        self.assertEqual((rc, out), (0, {"conformity": "NOT CLAIMED", "mode": "DRY_RUN", "ok": True, "plan_sha256": sha,
                                          "confirmation_token": f"EXEC-SIGN-{sha[:8].upper()}", "steps_validated": 2}))
        self.assertEqual(self._call(["--plan-json", str(plan)])[1]["mode"], "DRY_RUN")  # default mode
        self.runner.assert_not_called()

    def test_apply_refuses_wrong_or_missing_tty_token(self) -> None:
        plan = self._plan(self._valid_steps())

        def no_tty(_: str) -> str:
            raise OSError("no tty")

        for reader, err in ((lambda _: "EXEC-SIGN-00000000", "CONFIRMATION_TOKEN_MISMATCH_REFUSED"),
                            (lambda _: "", "CONFIRMATION_TOKEN_MISMATCH_REFUSED"), (no_tty, "NO_TTY_CONFIRMATION_REFUSED")):
            rc, out = self._call(["--plan-json", str(plan), "--apply"], reader)
            self.assertEqual((rc, out["ok"], out["error"], out["steps_executed"]), (2, False, err, 0))
        self.runner.assert_not_called()

    def test_apply_with_typed_token_runs_steps_and_stops_on_first_failure(self) -> None:
        plan = self._plan(self._valid_steps())
        token = self._call(["--plan-json", str(plan)])[1]["confirmation_token"]
        rc, out = self._call(["--plan-json", str(plan), "--apply"], lambda _: token + "\n")
        self.assertEqual((rc, out["ok"], out["steps_executed"]), (0, True, 2))
        self.runner.assert_any_call(["/usr/bin/codesign", "--verify", str(self.artifact)], shell=False, check=False, env=mock.ANY)
        self.runner.reset_mock()
        self.runner.side_effect = [SimpleNamespace(returncode=3), SimpleNamespace(returncode=0)]
        rc, out = self._call(["--plan-json", str(plan), "--apply"], lambda _: token)
        self.assertEqual((rc, out["ok"], out["failed_step"], self.runner.call_count), (1, False, 0, 1))
        self.runner.side_effect = FileNotFoundError(2, "absent")
        rc, out = self._call(["--plan-json", str(plan), "--apply"], lambda _: token)  # no traceback; reported as 127
        self.assertEqual((rc, out["results"][0]["returncode"], out["results"][0]["error"]), (1, 127, "FileNotFoundError"))

    def test_python_steps_need_isolated_allowlisted_script(self) -> None:  # W6 merge: python3 -c / -m / stdin ran any code
        script = esp.REPO_ROOT / "scripts/execute_signing_plan.py"
        for argv in (["-c", "print(1)"], ["-m", "http.server"], ["-"], ["-I", "-c", "x"], ["-I", "-"], ["-I", str(self.artifact)], ["-I", str(script)], []):
            rc, out = self._call(["--plan-json", str(self._plan([{"argv": [esp.PYTHON_BIN, *argv]}]))])
            self.assertEqual((rc, out["ok"], "PYTHON_" in out["error"]), (2, False, True), argv)
        with mock.patch.object(esp, "ALLOWED_PY_SCRIPTS", frozenset({"scripts/execute_signing_plan.py"})):  # positive control
            self.assertEqual(self._call(["--plan-json", str(self._plan([{"argv": [esp.PYTHON_BIN, "-I", str(script), "--help"]}]))])[0], 0)
        self.runner.assert_not_called()

    def test_apply_refuses_plan_swapped_after_confirmation(self) -> None:
        plan = self._plan(self._valid_steps())
        token = self._call(["--plan-json", str(plan)])[1]["confirmation_token"]

        def swap(_: str) -> str:
            self._plan(self._valid_steps()[:1])  # same plan.json, still valid, different bytes
            return token

        rc, out = self._call(["--plan-json", str(plan), "--apply"], swap)
        self.assertEqual((rc, out["error"]), (2, "PLAN_CHANGED_AFTER_CONFIRMATION_REFUSED"))
        self.runner.assert_not_called()

    def test_refuses_non_allowlisted_binaries_and_shell_tokens(self) -> None:
        cases = (("BINARY_NOT_ALLOWLISTED", ["/bin/sh", "-c", "true"]), ("BINARY_NOT_ALLOWLISTED", ["/usr/bin/../bin/codesign"]),
                 ("ARGV_SHELL_CHAIN_TOKEN", ["/usr/bin/codesign", "a;b"]), ("ARGV_NUL_BYTE", ["/usr/bin/codesign", "a\x00b"]),
                 ("ARGV_NOT_NONEMPTY_LIST", []), ("ARGV_ITEM_NOT_NONEMPTY_STRING", ["/usr/bin/codesign", ""]))
        for needle, argv in cases:
            plan = self._plan([{"argv": argv}])
            for mode in ("--dry-run", "--apply"):
                rc, out = self._call(["--plan-json", str(plan), mode], lambda _: "x")
                self.assertEqual(rc, 2, needle)
                self.assertIn(needle, out["error"])
        self.runner.assert_not_called()

    def test_refuses_symlink_hardlink_missing_inputs_and_symlink_plan(self) -> None:
        link = self.base / "link.zip"
        link.symlink_to(self.artifact)
        hard = self.base / "hard.zip"
        os.link(self.artifact, hard)
        for step, needle in (({"inputs": [str(link)]}, "INPUT_IS_SYMLINK"), ({"inputs": [str(hard)]}, "INPUT_HARDLINKED"),
                             ({"inputs": ["nope.zip"]}, "INPUT_MISSING"), ({"argv": ["/usr/bin/codesign", str(link)]}, "ARGV_PATH_IS_SYMLINK"),
                             ({"argv": ["/usr/bin/codesign", str(hard)]}, "ARGV_PATH_HARDLINKED"), ({"shell": True}, "UNKNOWN_KEYS")):
            rc, out = self._call(["--plan-json", str(self._plan([{"argv": ["/usr/bin/codesign", "--verify"], **step}]))])
            self.assertEqual(rc, 2, needle)
            self.assertIn(needle, out["error"])
        real_plan = self._plan([{"argv": ["/usr/bin/xcrun", "--version"]}], "real.json")
        plan_link = self.base / "plan_link.json"
        plan_link.symlink_to(real_plan)
        self.assertIn("PLAN_IS_SYMLINK", self._call(["--plan-json", str(plan_link)])[1]["error"])
        (self.base / "bad.json").write_text("{not json", encoding="utf-8")
        self.assertIn("PLAN_NOT_VALID_JSON", self._call(["--plan-json", str(self.base / "bad.json")])[1]["error"])
        self.runner.assert_not_called()

    def test_script_entrypoint_dry_run_and_exclusive_modes(self) -> None:
        for rel in ("scripts/execute_signing_plan.py", "scripts/signing_plan_workspace.py"):  # copies whose workspace holds self.base
            (self.base.parent / rel).parent.mkdir(exist_ok=True)
            (self.base.parent / rel).write_bytes((ROOT / rel).read_bytes())
        plan = self._plan(self._valid_steps())
        script = str(self.base.parent / "scripts/execute_signing_plan.py")
        ok = subprocess.run([PY, "-I", script, "--plan-json", str(plan)], capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual((ok.returncode, json.loads(ok.stdout)["mode"]), (0, "DRY_RUN"))
        both = subprocess.run([PY, "-I", script, "--plan-json", str(plan), "--dry-run", "--apply"],
                              capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(both.returncode, 2)
        no_tty = subprocess.run([PY, "-I", script, "--plan-json", str(plan), "--apply"], stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=60, check=False, start_new_session=True)
        self.assertEqual((no_tty.returncode, json.loads(no_tty.stdout)["error"]), (2, "NO_TTY_CONFIRMATION_REFUSED"))


class TestWarmCargoTargetDir(unittest.TestCase):
    def test_external_existing_dir_reused_and_others_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ext = Path(tmp) / "target"
            ext.mkdir()
            link = Path(tmp) / "target_link"
            link.symlink_to(ext, target_is_directory=True)
            self.assertEqual(warm_cargo_target(str(ext)), str(ext.resolve()))
            for bad in ("", "relative/target", str(link), str(Path(tmp) / "missing"), str(ROOT), str(ROOT / "tests")):
                self.assertIsNone(warm_cargo_target(bad), bad)
            if sys.platform != "win32":
                ext.chmod(0o777); self.assertIsNone(warm_cargo_target(str(ext)))  # a group/world-writable target could carry planted build artifacts
        src = (ROOT / "tests/test_v1_wave2_lane2_desktop_and_companions.py").read_text(encoding="utf-8")
        self.assertIn('warm_cargo_target(os.environ.get("CARGO_TARGET_DIR", "")) or str(Path(tmp) / "target")', src)
        self.assertIn('self.assertFalse((SRC_TAURI / "target").exists())', src)


if __name__ == "__main__":
    unittest.main()
