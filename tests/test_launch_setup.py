"""Real Command Center dispatch against invented project files only."""
from io import BytesIO
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.autopilot.binder_organizer import AutopilotOrganizer, deregister_background_worker
from apps.autopilot.os_service import get_autopilot_service_state, persist_autopilot_state
from apps.command_center import onboarding_routes as routes
from apps.command_center.server import CommandCenterStudio


class SetupTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node required for the compact widget")
    def test_widget_local_refresh_and_out_of_order_results(self):
        script = r"""
const assert = require("node:assert/strict");
const vm = require("node:vm");
const source = require("node:fs").readFileSync(process.argv[1], "utf8");
const rows = {}, calls = [], pending = [];
const document = {getElementById(id) {
  return rows[id] ||= {addEventListener(name, fn) { this[name] = fn; }};
}};
const window = {addEventListener() {}, openai:{callTool: (...args) => calls.push(args)}};
const fetch = url => {
  assert.equal(url, "/api/readiness-live?cmd=git%20push");
  return new Promise(resolve => pending.push((body, ok=true) => resolve({ok, json: async () => body})));
};
vm.runInNewContext(source, {document, window, fetch});
const refresh = rows["btn-widget-refresh"].click;
const score = () => rows["widget-score-val"].textContent;
const good = {status:"CHECKED", total_count:2, verified_count:1, completion_percent:50};
async function update(body, ok) {
  const done = refresh();
  assert.equal(score(), "–");
  pending.pop()(body, ok);
  await done;
}
(async () => {
  assert.equal(pending.length, 0);
  assert.equal(score(), "–");
  await update(good);
  assert.equal(score(), "50%");
  assert.equal(calls.length, 0);
  delete window.openai;
  window.location = {origin:"http://localhost"};
  window.parent = {postMessage: msg => calls.push(msg)};
  await update({...good, total_count:201, verified_count:200, completion_percent:99.5});
  assert.notEqual(score(), "100%");
  assert.equal(calls.length, 0);
  const older = refresh();
  await update({...good, status:"NO_FOLDERS"});
  pending.shift()(good);
  await older;
  assert.equal(rows["widget-reqs-text"].textContent, "No project files selected");
  for (const change of [{status:"LIMITED_SCOPE"}, {status:"ERROR"}, {total_count:0},
                        {completion_percent:null}, {completion_percent:100}, {verified_count:3}]) {
    await update({...good, ...change});
    assert.equal(score(), "–");
  }
  await update(good, false);
  assert.equal(score(), "–");
  assert.equal(calls.length, 0);
})().catch(e => { console.error(e); process.exitCode = 1; });
"""
        run = subprocess.run(["node", "-e", script, str(ROOT / "apps/command_center/static/sensor_sdk.js")],
                             capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, 0, run.stderr)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.addCleanup(deregister_background_worker, self.root)
        self.studio = CommandCenterStudio(self.root)
        for name in ("site", "site-extra"):
            (self.root / name).mkdir()
            (self.root / name / "source.py").write_text("sample = True")

    def request(self, name, payload=None, expected=200):
        headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430"}
        if payload is not None:
            headers["X-CompliAhead-CSRF"] = self.studio.csrf_token
        code, _, body = self.studio.dispatch_request(
            "GET" if payload is None else "POST", "/api/autopilot/" + name, headers,
            json.dumps(payload).encode() if payload is not None else b"")
        self.assertEqual(code, expected)
        return json.loads(body)

    def test_status_distinguishes_a_running_thread_from_current_monitoring(self):
        for beat, scan, error, expected in ((0, None, "", "starting"), (99, None, "", "waiting"),
                                             (99, 90, "", "running"), (39, 30, "", "stale"),
                                             (101, 30, "", "stale"), (99, 90, "OSError", "error")):
            worker = dict(worker_running=True, last_heartbeat_epoch=beat, last_successful_scan_epoch=scan,
                          last_error=error)
            with self.subTest(expected=expected), patch.object(routes, "background_worker_status", return_value=worker), \
                    patch.object(routes.time, "time", return_value=100), \
                    patch.object(AutopilotOrganizer, "_scan", side_effect=AssertionError("Unexpected scan")):
                self.assertEqual(self.request("status")["worker"]["activity"], expected)

    def test_worker_activity_matches_current_folders_and_markets_in_both_views(self):
        from bootstrap.runtime_status import runtime_report

        def select(folder=None, region="us"):
            persist_autopilot_state(self.root, {
                "installed": True, "watch_scope": "workspace_only" if folder else "all_files",
                "onboarding_profile": {"selected_folders": [folder] if folder else [], "regions": [region]}})

        def compare(expected):
            with patch.object(AutopilotOrganizer, "_scan", side_effect=AssertionError), \
                 patch("os.walk", side_effect=AssertionError):
                status = self.request("status")["worker"]
                self.assertEqual(status["activity"], expected)
                self.assertEqual(worker.status_dict()["activity"], expected)
                self.assertEqual(runtime_report(self.root)["worker"], expected)
                self.assertEqual(status["last_successful_scan_epoch"] is not None, expected == "running")

        select()
        worker = routes.get_or_create_background_worker(self.root, auto_start=False, watch_scope="all_files")
        with patch.object(worker, "is_running", return_value=True), patch("apps.autopilot.binder_organizer.monitor_tick"):
            worker.run_cycle()
            compare("running")
            for folder, region in (("site", "us"), ("site-extra", "us"), ("site-extra", "eu")):
                select(folder, region)
                compare("waiting")
                worker.run_cycle()
                compare("running")
                self.assertEqual(worker.status_dict()["watch_scope"], "workspace_only")
            (self.root / "site-extra").rename(self.root / "previous")
            compare("waiting")
            (self.root / "site-extra").mkdir()
            compare("waiting")
            worker.run_cycle()
            compare("running")

    def test_passive_status_with_and_without_configured_service(self):
        with patch.object(AutopilotOrganizer, "build_full_audit_binder", side_effect=AssertionError), \
             patch.object(routes, "get_or_create_background_worker", side_effect=AssertionError):
            initial = self.request("status")
            self.assertEqual(self.request("binder")["organizer"], initial["organizer"])
            self.assertEqual(initial["organizer"]["status"], "WAITING_FOR_SCAN")
            self.assertIsNone(initial["organizer"]["completion_percent"])
            self.assertFalse(initial["service"]["openai_plugin_bridge_ready"])
            self.assertEqual(initial["service"]["cloud_scopes"], [])
            self.assertFalse(initial["worker"]["worker_running"])
            persist_autopilot_state(self.root, {"installed": True, "watch_scope": "all_files",
                "cloud_scopes": ["openai_zk_sync"], "openai_plugin_bridge_ready": True})
            status = self.request("status")
            self.assertEqual(status["service"]["connections"], {"openai_zk_sync": "selected"})
            self.assertFalse(status["service"]["openai_plugin_bridge_ready"])
            self.assertFalse(status["worker"]["worker_running"])
            self.assertEqual(status["service"]["watched_roots"], [str(self.root)])

    def test_manual_selection_does_not_read_sibling_or_start_services(self):
        opened = []
        original = Path.open

        def observe(path, *args, **kwargs):
            if path.name == "source.py":
                opened.append(path)
            return original(path, *args, **kwargs)

        with patch.object(Path, "open", observe), \
             patch.object(routes, "install_persistent_os_services", side_effect=AssertionError), \
             patch.object(routes, "uninstall_persistent_os_services", side_effect=AssertionError), \
             patch.object(routes, "get_or_create_background_worker", side_effect=AssertionError):
            info = self.request("onboard-install", {"watch_scope": "workspace_only", "selected_folders": ["site"]})
            self.assertEqual(info["organizer"]["status"], "PARTIAL")
            self.assertEqual(info["covenant_preview"]["status"], "UNSIGNED_PREVIEW")
            self.assertEqual(info["service"]["watched_roots"], [str(self.root / "site")])
            self.assertFalse(info["service"]["installed"])
            self.assertEqual(info["service"]["cloud_scopes"], [])
            self.assertEqual(self.request("status")["organizer"]["status"], "PARTIAL")
            clear = self.request("onboard-install", {"watch_scope": "workspace_only", "selected_folders": []})
            self.assertEqual(clear["organizer"]["status"], "NO_FOLDERS")
            self.assertEqual(self.request("scan-now", {})["organizer"]["status"], "NO_FOLDERS")
            code, _, data = self.studio.dispatch_request("GET", "/api/autopilot/binder.zip",
                                                       {"Host": "localhost:8430"})
            self.assertEqual(code, 200)
            with ZipFile(BytesIO(data)) as archive:
                self.assertEqual(archive.namelist(), ["MANIFEST_SHA256.json"])
                manifest = json.loads(archive.read("MANIFEST_SHA256.json"))
                self.assertEqual(manifest["status"], "NO_FOLDERS")
                self.assertEqual(manifest["binder_deliverables"], [])
                self.assertIsNone(manifest["completion_percent"])
            self.assertEqual(self.request("status")["service"]["watched_roots"], [])
        self.assertEqual(opened, [self.root / "site/source.py"])

    def test_explicit_empty_markets_do_not_expand_or_start_a_scan(self):
        with patch.object(AutopilotOrganizer, "_scan", side_effect=AssertionError):
            for regions in ([], None):
                self.request("onboard-install", {"watch_scope": "all_files", "regions": regions}, expected=400)
            self.request("onboarding-state", {"state": {"regions": []}})
            self.request("scan-now", {}, expected=400)
            self.assertTrue(self.request("status")["can_start_scan"])

    def test_manual_scan_uses_draft_regions_until_configured(self):
        self.request("onboarding-state", {"state": {"regions": ["eu"]}})
        org = self.request("scan-now", {})["organizer"]
        self.assertEqual(org["regions"], ["eu"])
        self.assertEqual({item["filename"][:2] for item in org["binder_deliverables"]}, {"01", "02", "03", "04"})
        self.request("onboarding-state", {"state": {"regions": ["us"]}})
        self.assertEqual(self.request("scan-now", {})["organizer"]["regions"], ["eu"])

    def test_explicit_markets_update_without_changing_monitor_registration(self):
        persist_autopilot_state(self.root, {"installed": True, "os_registration_mode": "STAGED",
            "watch_scope": "workspace_only", "onboarding_profile": {"regions": ["eu"], "selected_folders": ["site/"]}})
        with patch.object(routes, "install_persistent_os_services", side_effect=AssertionError), \
             patch.object(routes, "get_or_create_background_worker", side_effect=AssertionError):
            for extra, expected in (({}, ["eu"]), ({"regions": ["us"]}, ["us"]), ({}, ["us"])):
                result = self.request("onboard-install", {"selected_folders": ["site"], **extra})
                org = result["organizer"]
                self.assertEqual(org["regions"], expected)
                self.assertEqual(org["scan_scope"]["selected_folders"], ["site/"])
                self.assertEqual(result["service"]["os_registration_mode"], "STAGED")
                self.assertEqual(self.request("status")["organizer"]["regions"], expected)

    def test_manual_scan_preserves_service_and_cannot_broaden_scope(self):
        persist_autopilot_state(self.root, {"installed": True, "os_registration_mode": "STAGED",
            "watch_scope": "workspace_only", "onboarding_profile": {"selected_folders": ["site/"]}})
        with patch.object(routes, "uninstall_persistent_os_services", side_effect=AssertionError), \
             patch.object(routes, "deregister_background_worker", side_effect=AssertionError):
            self.request("onboard-install", {"always_on": False, "watch_scope": "all_files"}, expected=409)
            out = self.request("onboard-install", {"always_on": False, "watch_scope": "workspace_only",
                                                    "selected_folders": ["site/"]})
        self.assertTrue(out["service"]["installed"])
        self.assertEqual(get_autopilot_service_state(self.root)["os_registration_mode"], "STAGED")

    def test_service_changes_require_boolean_choice(self):
        with patch.object(routes, "install_persistent_os_services", side_effect=AssertionError):
            for raw in (None, "false", 1):
                self.request("onboard-install", {"always_on": raw}, expected=400)
                self.request("service-toggle", {"enable": raw}, expected=400)
            self.request("service-toggle", {}, expected=400)
            self.request("onboard-install", {"selected_folders": ["../other"]}, expected=400)

    def studio_request(self, route, body=None):
        headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                   "X-CompliAhead-CSRF": self.studio.csrf_token}
        code, _, content = self.studio.dispatch_request(
            "GET" if body is None else "POST", "/api/" + route, headers,
            b"" if body is None else json.dumps(body).encode())
        self.assertEqual(code, 200)
        return json.loads(content)

    def test_studio_requires_saved_selection_before_inspection(self):
        opened = []
        original = Path.open

        def observe(path, *args, **kwargs):
            if path.name == "source.py":
                opened.append(path.relative_to(self.root).as_posix())
            return original(path, *args, **kwargs)

        with patch.object(Path, "open", observe), \
             patch.object(routes, "ReadinessOracle", side_effect=AssertionError), \
             patch.object(routes, "build_inchat_simulation_response", side_effect=AssertionError), \
             patch("apps.command_center.server.evaluate_project_publish_readiness", side_effect=AssertionError), \
             patch.object(routes, "evaluate_project_publish_readiness", side_effect=AssertionError):
            self.request("onboarding-state", {"state": {"watch_scope": "all_files"}})
            for folders in (None, ["site"], []):
                if folders is not None:
                    self.request("onboard-install", {"watch_scope": "workspace_only", "selected_folders": folders})
                opened.clear()
                preview = self.studio_request("readiness-live?cmd=sample")
                self.assertEqual(preview["status"], "LIMITED_SCOPE" if folders else "NO_FOLDERS")
                self.assertFalse(preview["all_verified"])
                self.assertIsNone(preview["completion_percent"])
                self.assertFalse(preview["publish_readiness"]["allowed"])
                chat = self.studio_request("inchat-simulate", {"chat_prompt": "Check this project"})
                self.assertEqual(chat["workspace_scan"]["status"], preview["status"])
                self.assertIsNone(chat["workspace_scan"]["readiness_pct"])
                self.assertIsNone(chat["claude_mcp_apps"]["action_card"]["readiness_score_pct"])
                self.assertEqual(opened, [])
                result = self.studio_request("questionnaire-evaluate", {"watch_scope": "all_files"})
                self.assertFalse(result["publish_readiness"]["allowed"])
                self.assertEqual(opened, ["site/source.py"] if folders else [])
                self.assertEqual(result["project_scan"]["source_files"], opened)

    def test_studio_preview_counts_and_decision_are_independent(self):
        self.request("onboard-install", {"watch_scope": "all_files"})
        with patch.object(routes, "ReadinessOracle") as oracle, \
             patch.object(routes, "evaluate_project_publish_readiness",
                   return_value={"allowed": False}) as check:
            verify = oracle.return_value.verify_all
            verify.return_value = {"total_count": 0, "all_verified": True, "completion_percent": 100}
            preview = self.studio_request("readiness-live?cmd=sample")
            self.assertEqual(preview["status"], "NO_CHECKS")
            self.assertFalse(preview["all_verified"])
            self.assertIsNone(preview["completion_percent"])
            verify.return_value = {"total_count": 2, "verified_count": 1, "completion_percent": 50}
            preview = self.studio_request("readiness-live?cmd=sample")
            self.assertEqual(preview["completion_percent"], 50)
            self.assertFalse(preview["publish_readiness"]["allowed"])
            check.assert_called_with(self.root, command_line="sample")
            for change in ({"genesis": {"genesis_complete": False}}, {"completion_percent": 100},
                           {"verified_count": -1}, {"total_count": True}):
                verify.return_value = {"total_count": 2, "verified_count": 1, "completion_percent": 50, **change}
                code, _, raw = self.studio.dispatch_request("GET", "/api/readiness-live", {"Host": "localhost:8430"})
                self.assertEqual(code, 503)
                self.assertFalse(json.loads(raw)["publish_readiness"]["allowed"])

    def test_rescan_cannot_change_target_after_page_load(self):
        chosen = self.request("onboard-install", {"watch_scope": "workspace_only", "selected_folders": ["site"]})
        payload = {"expected_scope": chosen["organizer"]["scan_scope"]}
        self.assertEqual(self.request("scan-now", payload)["organizer"]["status"], "PARTIAL")
        with patch.object(AutopilotOrganizer, "build_full_audit_binder", side_effect=AssertionError):
            persist_autopilot_state(self.root, {"watch_scope": "all_files"})
            self.request("scan-now", payload, expected=409)
            (self.root / ".nomos42_data/autopilot/autopilot_state.json").unlink()
            self.request("scan-now", payload, expected=409)

    def test_cpu_change_retains_initial_manual_target(self):
        for selected in (["site"], []):
            with self.subTest(folders=selected):
                if selected:
                    self.request("onboarding-state", {"state": {"watch_scope": "workspace_only",
                                                               "selected_folders": selected}})
                    result = self.request("scan-now", {})
                else:
                    result = self.request("onboard-install", {"watch_scope": "workspace_only",
                                                              "selected_folders": selected})
                self.request("cpu-mode", {"cpu_mode": "balanced"})
                status = self.request("status")
                self.assertEqual(status["organizer"], result["organizer"])
                self.assertEqual(status["service"]["watched_roots"], [str(self.root / f) for f in selected])
                self.assertFalse(status["service"]["installed"])

    def test_stop_requires_confirmation_from_service(self):
        for state in ({"installed": True}, {"installed": False, "host_service_skipped": "REMOVAL_UNCONFIRMED"}):
            with patch.object(routes, "uninstall_persistent_os_services", return_value=state):
                result = self.request("toggle-service", {"enable": False}, expected=409)
                self.assertEqual(result, {"ok": False, "error": "REMOVAL_UNCONFIRMED"})

    def test_first_scan_does_not_expand_after_service_pause(self):
        first = self.request("scan-now", {})["organizer"]
        self.assertEqual(first["scan_scope"]["mode"], "all_files")
        self.request("cpu-mode", {"cpu_mode": "balanced"})
        self.request("service-toggle", {"enable": False, "dry_os_register": True})
        self.assertEqual(self.request("status")["organizer"], first)

    def test_explicit_whole_project_keeps_missing_check_count_unknown(self):
        result = self.request("onboard-install", {"always_on": False, "watch_scope": "all_files"})
        self.assertEqual(result["organizer"]["status"], "SCAN_COMPLETE")
        self.assertEqual(result["organizer"]["total_count"], 0)
        self.assertIsNone(result["organizer"]["completion_percent"])
        self.assertFalse(result["worker"]["worker_running"])

    def test_explicit_background_setup_with_temporary_registration(self):
        result = self.request("onboard-install", {"always_on": True, "watch_scope": "workspace_only",
                              "selected_folders": ["site"], "dry_os_register": True})
        self.assertTrue(result["worker"]["worker_running"])
        self.assertFalse(result["service"]["os_registration_confirmed"])
        stop = self.request("service-toggle", {"enable": False, "dry_os_register": True})
        self.assertFalse(stop["service"]["installed"])
        self.assertFalse(stop["worker"]["worker_running"])
