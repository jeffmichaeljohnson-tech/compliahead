"""Synthetic daemon activity, sign-in choices and account scheduling."""
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from apps.autopilot import background_status as bg, live_monitor, os_service
from apps.command_center.server import CommandCenterStudio
from bootstrap.fs_file_lock import FileLockTimeout
from bootstrap.runtime_status import runtime_report


@unittest.skipUnless(os.name == "posix", "Separate process observation requires advisory locks")
class BackgroundTests(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.object(tempfile, "tempdir", str(base)))
        self.enterContext(patch.object(Path, "home", return_value=base))
        self.root = base / "project"
        self.root.mkdir()
        self.studio = CommandCenterStudio(self.root)
        self.headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                        "Content-Type": "application/json", "X-CompliAhead-CSRF": self.studio.csrf_token}
        self.register = self.enterContext(patch.object(os_service.subprocess, "run", return_value=Mock(returncode=0)))
        os_service.persist_autopilot_state(self.root, {"watch_scope":"all_files", "cpu_mode":"balanced"})

    def choice(self):
        report = runtime_report(self.root)
        self.assertNotIn(str(self.root), json.dumps(report))
        return report["background"]

    def select(self, row, expected=200, headers=None, **extra):
        payload = {"action":row["action"], "revision":row["revision"], **extra}
        code, _, body = self.studio.dispatch_request("POST", "/api/autopilot/background",
            self.headers | (headers or {}), json.dumps(payload).encode())
        self.assertEqual(code, expected)
        return json.loads(body)

    def mac(self):
        self.enterContext(patch.object(sys, "platform", "darwin"))
        self.enterContext(patch.object(os_service, "_ephemeral_roots", return_value=()))
        self.enterContext(patch.dict(os.environ, {"COMPLIAHEAD_DISABLE_OS_REGISTER":""}))

    def test_explicit_choice_registration_is_not_activity_and_removal_is_checked(self):
        self.mac()
        row = self.choice()
        self.assertEqual(row["action"], "start")
        self.select(row, 403, headers={"X-CompliAhead-CSRF":""})
        self.select(row, 409, other=True)
        self.register.assert_not_called()
        self.assertEqual(self.select(row), {"status":"registered"})
        args = plistlib.loads(bg.login_path().read_bytes())["ProgramArguments"]
        self.assertEqual(args[-2:], ["--id", bg.current_scope(self.root)])
        self.select(row, 409)
        stop = self.choice()
        self.assertEqual((stop["action"], stop["activity"]), ("stop", "unobserved"))
        self.register.return_value = Mock(returncode=1)
        self.select(stop, 409)
        self.assertTrue(bg.login_path().is_file())
        self.register.return_value = Mock(returncode=0)
        self.assertEqual(self.select(stop), {"status":"removed"})
        self.assertFalse(bg.login_path().exists())
        self.assertEqual(self.choice()["action"], "start")

    def test_no_registration_on_temp_unselected_or_changed_scope(self):
        self.assertIsNone(self.choice()["action"])
        self.mac()
        previous = self.choice()
        os_service.persist_autopilot_state(self.root, {"watch_scope":"workspace_only"})
        self.assertEqual(self.choice()["reason"], "scope")
        self.select(previous, 409)
        self.register.assert_not_called()

    def test_other_project_login_item_untouched(self):
        self.mac()
        row = self.choice()
        path = bg.login_path()
        path.parent.mkdir(parents=True)
        path.write_bytes(b"other item")
        self.select(row, 409)
        self.assertEqual(self.choice()["reason"], "occupied")
        os_service.uninstall_persistent_os_services(self.root)
        self.assertEqual(path.read_bytes(), b"other item")
        self.register.assert_not_called()

    def test_cross_process_lock_and_recent_successful_scan_required(self):
        code = """
import sys, tempfile, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from apps.autopilot import background_status as bg
root = Path(sys.argv[2])
tempfile.tempdir = str(root.parent)
with bg.worker_session(root) as publish:
    now = int(time.time())
    publish(dict(last_heartbeat_epoch=now, last_successful_scan_epoch=now,
                 last_error='', cycle_scope=bg.current_scope(root)))
    print('ready', flush=True)
    sys.stdin.readline()
"""
        with subprocess.Popen([sys.executable, "-I", "-B", "-c", code, str(ROOT), str(self.root)],
                              cwd=self.root, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as child:
            try:
                self.assertEqual(child.stdout.readline().strip(), "ready")
                report = runtime_report(self.root)
                self.assertEqual((report["worker"], report["background"]["activity"]), ("unobserved", "running"))
                with self.assertRaises(FileLockTimeout), bg.worker_session(self.root):
                    self.fail("Duplicate daemon")
                os_service.persist_autopilot_state(self.root, {"watch_scope":"workspace_only"})
                self.assertEqual(bg.observed(self.root), "scope_changed")
            finally:
                child.stdin.close()
            self.assertEqual(child.wait(5), 0)
        self.assertEqual(bg.observed(self.root), "unobserved")

    def test_error_stale_and_invalid_markers_do_not_claim_success(self):
        with bg.worker_session(self.root) as publish:
            now = int(time.time())
            self.assertEqual(bg.observed(self.root), "starting")
            publish(dict(last_heartbeat_epoch=now, last_successful_scan_epoch=None,
                         last_error="failed", cycle_scope=bg.current_scope(self.root)))
            self.assertEqual(bg.observed(self.root), "error")
            with patch.object(time, "time", return_value=now + 61):
                self.assertEqual(bg.observed(self.root), "stale")
            (bg._directory(self.root, False) / "worker.json").write_text("{}")
            self.assertEqual(bg.observed(self.root), "unknown")

    def test_account_work_stays_in_studio_while_separate_worker_refreshes_project(self):
        studio, stop = Mock(workspace_root=self.root), Mock()
        stop.wait.side_effect = [False, True]
        stop.is_set.return_value = False
        with patch.object(bg, "observed", return_value="running"), patch.object(live_monitor, "tick") as tick:
            live_monitor.studio_loop(studio, stop)
        studio.connections.background.refresh.assert_called_once()
        studio.youtube.refresh_monitor.assert_called_once()
        tick.assert_not_called()

    def test_module_manifest_uses_virtual_environment_interpreter(self):
        from apps.autopilot.service_manifests import render_os_service_manifests
        data = render_os_service_manifests(self.root, force_module_mode=True)["macos_launchagent_plist"]
        args = plistlib.loads(data.encode())["ProgramArguments"]
        self.assertEqual(args[:6], [sys.executable, "-I", "-m", "bootstrap.cli_main", "autopilot", "daemon"])
