#!/opt/homebrew/bin/python3 -I
"""
Autopilot login-item crash-loop regression suite (`tests/test_autopilot_login_item_crashloop.py`).

On 2026-11-01 a full test-suite run from a scratch copy left a real
`~/Library/LaunchAgents/org.compliahead.autopilot.plist` behind. It pointed at a temporary
workspace and at code in a scratch folder, and every launch exited 2 because the
`compliahead autopilot` parser rejected the `--workspace` flag the plist passes. With
`KeepAlive = true`, launchd restarted it every 10 seconds. These tests pin each link of
that chain. None of them touches the real login items: `subprocess.run` inside
`os_service` is replaced by a recorder and `HOME` points at a throwaway folder.
"""

from __future__ import annotations

import json
import os
import plistlib
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import apps.autopilot.os_service as osvc  # noqa: E402
from apps.autopilot.service_manifests import LAUNCH_AGENT_LABEL, render_os_service_manifests  # noqa: E402

inferred_anger_or_yelling: bool = False


class _Recorder:
    """Stands in for `subprocess.run` inside `os_service` so launchctl is never reached."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def __call__(self, cmd, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003
        self.calls.append([str(c) for c in cmd])
        return subprocess.CompletedProcess(cmd, 0, b"", b"")


class _SandboxedHome(unittest.TestCase):
    def setUp(self) -> None:
        self._ws = tempfile.TemporaryDirectory()
        self._home = tempfile.TemporaryDirectory()
        self.ws = Path(self._ws.name).resolve()
        self.home = Path(self._home.name).resolve()
        self.rec = _Recorder()
        patches = [
            mock.patch.dict(os.environ, {"HOME": str(self.home), "USERPROFILE": str(self.home)}),
            mock.patch.object(osvc.subprocess, "run", self.rec),
            mock.patch.object(osvc.sys, "platform", "darwin"),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        # W6 merge: the gate runner exports COMPLIAHEAD_DISABLE_OS_REGISTER=1; launchctl and HOME are mocked, so clear it here.
        os.environ.pop("COMPLIAHEAD_DISABLE_OS_REGISTER", None)
        self.addCleanup(self._ws.cleanup)
        self.addCleanup(self._home.cleanup)
        self.addCleanup(self._deregister_and_drain_autopilot)

    def _deregister_and_drain_autopilot(self) -> None:
        from apps.autopilot.binder_organizer import binder_synthesis_lock, deregister_background_worker

        deregister_background_worker(self.ws)
        if (auto := self.ws / ".nomos42_data/autopilot").is_dir():
            with binder_synthesis_lock(self.ws, auto):
                pass

    @property
    def user_plist(self) -> Path:
        return self.home / "Library" / "LaunchAgents" / f"{LAUNCH_AGENT_LABEL}.plist"


class TestNoLoginItemForThrowawayPaths(_SandboxedHome):
    def test_install_without_dry_flag_refuses_a_temporary_workspace(self) -> None:
        state = osvc.install_persistent_os_services(self.ws)
        self.assertEqual(self.rec.calls, [])
        self.assertFalse(self.user_plist.exists())
        self.assertTrue(state["os_registration_mode"].startswith("REFUSED_EPHEMERAL_"), state["os_registration_mode"])
        self.assertTrue((self.ws / ".nomos42_data/autopilot/services" / f"{LAUNCH_AGENT_LABEL}.plist").is_file())

    def test_uninstall_without_dry_flag_leaves_real_login_items_alone_for_a_temporary_workspace(self) -> None:
        self.user_plist.parent.mkdir(parents=True)
        self.user_plist.write_bytes(b"<plist/>")
        osvc.uninstall_persistent_os_services(self.ws)
        self.assertEqual(self.rec.calls, [])
        self.assertTrue(self.user_plist.is_file())

    def test_toggle_route_as_sent_by_the_os_layer_reset_button_registers_nothing(self) -> None:
        from apps.command_center.server import CommandCenterStudio

        studio = CommandCenterStudio(workspace_root=self.ws, origin="http://localhost:8432")
        hdrs = {"Host": "localhost:8432", "Origin": "http://localhost:8432", "Content-Type": "application/json", "X-CompliAhead-CSRF": studio.csrf_token}
        code, _, _ = studio.dispatch_request("POST", "/api/autopilot/toggle-service", hdrs, b'{"enable": true}')
        self.assertEqual(code, 200)
        self.assertEqual(self.rec.calls, [])
        self.assertFalse(self.user_plist.exists())

    def test_toggle_route_returns_json_for_refused_and_raising_installs(self) -> None:
        from apps.command_center import onboarding_routes
        from apps.command_center.server import CommandCenterStudio

        studio = CommandCenterStudio(workspace_root=self.ws, origin="http://localhost:8432")
        hdrs = {"Host": "localhost:8432", "Origin": "http://localhost:8432", "Content-Type": "application/json", "X-CompliAhead-CSRF": studio.csrf_token}
        code, _, body = studio.dispatch_request("POST", "/api/autopilot/toggle-service", hdrs, b'{"enable": true}')
        self.assertEqual((code, json.loads(body)["service"]["os_registration_mode"][:18]), (200, "REFUSED_EPHEMERAL_"))
        # W6 merge: a symlinked/missing workspace raises in install; the route must answer JSON 409, not an unhandled error.
        with mock.patch.object(onboarding_routes, "install_persistent_os_services", side_effect=PermissionError("BLOCKED: X")):
            code, _, body = studio.dispatch_request("POST", "/api/autopilot/toggle-service", hdrs, b'{"enable": true}')
        self.assertEqual((code, json.loads(body)), (409, {"ok": False, "error": "BLOCKED: X"}))
        self.assertEqual(self.rec.calls, [])

    def test_block_reason_names_scratch_code_and_temporary_workspaces(self) -> None:
        stable = self.home / "project"
        with mock.patch.object(osvc, "_ephemeral_roots", return_value=(self.ws,)):
            self.assertEqual(osvc.os_registration_block_reason(self.ws), "EPHEMERAL_WORKSPACE_PATH")
        with mock.patch.object(osvc, "_ephemeral_roots", return_value=(ROOT,)):
            self.assertEqual(osvc.os_registration_block_reason(stable), "EPHEMERAL_CODE_PATH")
        with mock.patch.object(osvc, "_ephemeral_roots", return_value=()):
            self.assertEqual(osvc.os_registration_block_reason(stable), "")

    def test_disable_env_blocks_registration_on_any_path(self) -> None:
        with mock.patch.object(osvc, "_ephemeral_roots", return_value=()):
            with mock.patch.dict(os.environ, {"COMPLIAHEAD_DISABLE_OS_REGISTER": " 1 "}):
                self.assertEqual(osvc.os_registration_block_reason(self.home / "project"), "OS_REGISTER_DISABLED")
                state = osvc.install_persistent_os_services(self.ws)
            with mock.patch.dict(os.environ, {"COMPLIAHEAD_DISABLE_OS_REGISTER": "0"}):
                self.assertEqual(osvc.os_registration_block_reason(self.home / "project"), "")
            for word in ("true", "YES", "On"):  # W6 merge: pins the 1/true/yes/on spelling (a mutant accepting only "1" passed)
                with mock.patch.dict(os.environ, {"COMPLIAHEAD_DISABLE_OS_REGISTER": word}):
                    self.assertEqual(osvc.os_registration_block_reason(self.home / "project"), "OS_REGISTER_DISABLED", word)
        self.assertEqual((self.rec.calls, state["os_registration_mode"]), ([], "REFUSED_OS_REGISTER_DISABLED"))

    def test_temp_root_match_ignores_case_on_macos(self) -> None:
        with mock.patch.object(osvc, "_ephemeral_roots", return_value=(Path("/private/tmp"),)):
            self.assertEqual(osvc.os_registration_block_reason(Path("/PRIVATE/TMP/project")), "EPHEMERAL_WORKSPACE_PATH")

    def test_a_folder_at_the_launchagent_path_is_reported_as_a_block(self) -> None:
        self.user_plist.mkdir(parents=True)
        with mock.patch.object(osvc, "_ephemeral_roots", return_value=()):
            state = osvc.install_persistent_os_services(self.ws)
            osvc.uninstall_persistent_os_services(self.ws)
        self.assertEqual((self.rec.calls, state["os_registration_mode"]), ([], "REFUSED_LAUNCHAGENT_PATH_NOT_A_FILE"))
        self.assertTrue(self.user_plist.is_dir())


class _FakeWorker:
    def __init__(self, alive: bool) -> None:
        self.alive, self.terminated = alive, False

    def is_running(self) -> bool:
        return self.alive and not self.terminated

    def terminate_worker(self) -> None:
        self.terminated = True


class TestDaemonLifecycle(unittest.TestCase):
    """Exit non-zero when the worker dies (launchd restarts it); exit 0 once its workspace is gone or replaced."""

    def setUp(self) -> None:
        old_umask = os.umask(0o022)
        os.umask(old_umask)
        self.addCleanup(os.umask, old_umask)  # the daemon path sets umask 077 for the whole process
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.ws = Path(self._tmp.name).resolve() / "project"
        self.ws.mkdir()

    def _run_daemon(self, worker: _FakeWorker, on_first_sleep=None) -> tuple[int, int]:  # noqa: ANN001
        sleeps = []

        def fake_sleep(_seconds: float) -> None:
            sleeps.append(_seconds)
            if len(sleeps) == 1 and on_first_sleep is not None:
                on_first_sleep()
            if len(sleeps) > 5:
                worker.alive = False  # safety stop so a missing check cannot hang the suite

        with mock.patch("apps.autopilot.binder_organizer.get_or_create_background_worker", return_value=worker), mock.patch(
            "apps.autopilot.binder_organizer.deregister_background_worker", side_effect=lambda _ws: worker.terminate_worker() or True
        ), mock.patch.object(osvc.time, "sleep", fake_sleep):
            rc = osvc.cli_run_autopilot(["daemon", "--workspace", str(self.ws)])
        return rc, len(sleeps)

    def test_worker_that_stops_on_its_own_exits_nonzero_so_it_is_restarted(self) -> None:
        self.assertEqual(self._run_daemon(_FakeWorker(alive=False))[0], 1)

    def test_workspace_deleted_while_running_stops_the_worker_and_exits_zero(self) -> None:
        worker = _FakeWorker(alive=True)
        rc, sleeps = self._run_daemon(worker, lambda: __import__("shutil").rmtree(self.ws))
        self.assertEqual((rc, worker.terminated, sleeps), (0, True, 1))

    def test_workspace_recreated_in_place_is_not_mistaken_for_the_original(self) -> None:
        worker = _FakeWorker(alive=True)

        def replace() -> None:
            self.ws.rename(self.ws.with_name("project_old"))
            (self.ws / ".nomos42_data").mkdir(parents=True)  # what the worker leaves when it re-creates a deleted folder

        rc, sleeps = self._run_daemon(worker, replace)
        self.assertEqual((rc, worker.terminated, sleeps), (0, True, 1))


class TestStableWorkspaceStillRegisters(_SandboxedHome):
    """The guard must not switch the feature off: a stable workspace still gets its login item."""

    def test_install_registers_when_neither_workspace_nor_code_is_ephemeral(self) -> None:
        with mock.patch.object(osvc, "_ephemeral_roots", return_value=()):
            state = osvc.install_persistent_os_services(self.ws)
        self.assertTrue(self.user_plist.is_file())
        self.assertEqual([c[:2] for c in self.rec.calls], [["/bin/launchctl", "bootout"], ["/bin/launchctl", "bootstrap"]])
        self.assertEqual(state["os_registration_mode"], "MACOS_LAUNCHAGENT_LOADED")

    def test_dry_flag_still_wins(self) -> None:
        with mock.patch.object(osvc, "_ephemeral_roots", return_value=()):
            state = osvc.install_persistent_os_services(self.ws, dry_os_register=True)
        self.assertEqual((self.rec.calls, state["os_registration_mode"]), ([], "DRY_RUN_VERIFIED"))


class TestRenderedCommandLineIsAccepted(unittest.TestCase):
    """The exact argv the plist hands launchd must parse; `status` stands in for `daemon` so nothing keeps running."""

    def _run(self, argv: list[str], cwd: Path, env_extra: dict[str, str]) -> subprocess.CompletedProcess:
        home = env_extra.pop("HOME")
        env = {"PATH": "/usr/bin:/bin", "HOME": home, "USERPROFILE": home, "PYTHONSAFEPATH": "1", "PYTHONNOUSERSITE": "1", **env_extra}
        return subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=120, check=False)

    def test_plist_program_arguments_parse_and_honor_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as ws_raw, tempfile.TemporaryDirectory() as other_raw, tempfile.TemporaryDirectory() as home:
            ws, other = Path(ws_raw).resolve(), Path(other_raw).resolve()
            plist = plistlib.loads(render_os_service_manifests(ws)["macos_launchagent_plist"].encode("utf-8"))
            argv = list(plist["ProgramArguments"])
            self.assertIn("--workspace", argv)
            argv[argv.index("daemon")] = "status"
            proc = self._run(argv, other, {"HOME": home})
            self.assertNotIn("unrecognized arguments", proc.stderr)
            self.assertEqual(proc.returncode, 0, proc.stderr[-800:])
            self.assertEqual(json.loads(proc.stdout)["watched_roots"][0], str(ws))

    def test_daemon_exits_cleanly_when_its_workspace_is_gone(self) -> None:
        with tempfile.TemporaryDirectory() as parent, tempfile.TemporaryDirectory() as home:
            gone = Path(parent).resolve() / "deleted_project"
            proc = subprocess.run(
                [sys.executable, "-I", str(ROOT / "compliahead"), "autopilot", "daemon", "--workspace", str(gone)],
                cwd=parent, env={"PATH": "/usr/bin:/bin", "HOME": home}, capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr[-800:])
            self.assertIn("WORKSPACE_MISSING", proc.stderr)
            self.assertFalse(gone.exists())


class TestRestartPolicyStopsOnCleanExit(unittest.TestCase):
    def test_launchagent_and_systemd_restart_only_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            m = render_os_service_manifests(Path(tmp))
        plist = plistlib.loads(m["macos_launchagent_plist"].encode("utf-8"))
        self.assertEqual(plist["KeepAlive"], {"SuccessfulExit": False})
        self.assertEqual(plist["ThrottleInterval"], 30)
        self.assertIn("Restart=on-failure", m["linux_systemd_unit"])
        self.assertNotIn("Restart=always", m["linux_systemd_unit"])


class TestOsLayerResetIsDryRun(unittest.TestCase):
    def test_every_os_layer_toggle_service_post_carries_the_dry_flag(self) -> None:
        js = (ROOT / "apps/command_center/static/os_layer.js").read_text(encoding="utf-8")
        posts = re.findall(r"apiPost\(\s*['\"]/api/autopilot/toggle-service['\"]\s*,\s*(\{[^}]*\})", js)
        self.assertGreaterEqual(len(posts), 2, posts)
        for body in posts:
            self.assertIn("dry_os_register: true", body)


if __name__ == "__main__":
    unittest.main()
