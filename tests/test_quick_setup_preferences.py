"""Quick preferences cannot complete a scan or discard a pending level."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from test_phase18_full_surface_wiring import NODE_HARNESS, _page_tree
from apps.command_center.server import CommandCenterStudio

STATIC = ROOT / "apps/command_center/static"
NODE = shutil.which("node")
inferred_anger_or_yelling: bool = False

MOCK = r"""
  fetch: async (u, o) => {
    const json = (status, data) => ({status, ok: status===200, json: async () => data});
    if (u === "/api/autopilot/status") return json(200, {
      service:{installed:false}, worker:{worker_running:false}, organizer:{}, onboarding_state:{}, covenant:{signed:false}
    });
    if (u === "/api/autopilot/onboarding-state") {
      const patch = JSON.parse(o.body).state;
      report.submissions = (report.submissions || []).concat([patch]);
      if (report.submissions.length === 1) return json(503, {});
      if (report.submissions.length === 2) return json(200, {ok:true, onboarding_state:{}});
      return json(200, {ok:true, onboarding_state:patch});
    }
    return json(200,{});
  },
"""

SCENARIO = r"""
  async preferences() {
    windowObj.location.assign = url => {report.navigation=url};
    await wait(60);
    $("open-setup").click();
    $("onboard-next").click();
    $("beliefs-toggle").click();
    $("onboard-next").click();
    for (let i=0;i<2;i++) {
      $("onboard-project").click();
      await until(() => $("onboard-save-error").textContent.includes("try again"), "failed save");
      if ($("ceremony-layer").getAttribute("hidden") !== null || report.navigation)
        throw new Error("dismissed before confirmation");
    }
    $("onboard-project").click();
    await until(() => !!report.navigation, "project setup");
  },
"""


class QuickPreferences(unittest.TestCase):
    @unittest.skipUnless(NODE, "requires node")
    def test_retry_then_open_project_after_confirmed_save(self):
        source = NODE_HARNESS.replace("  fetch: (u, o) => fetch(new URL(String(u), spec.base), o),", MOCK)
        source = source.replace("const scenarios = {", "const scenarios = {" + SCENARIO)
        spec = {"base": "http://localhost:8430", "path": "/os-layer", "scenario": "preferences",
                "tree": _page_tree(STATIC / "os_layer.html"),
                "scripts": [str(STATIC / f) for f in ("sensor_sdk.js", "os_layer.js")]}
        proc = subprocess.run([NODE, "-e", source], input=json.dumps(spec), capture_output=True, text=True, timeout=20)
        self.assertEqual(proc.returncode, 0, proc.stderr[:600])
        result = json.loads(proc.stdout)
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["navigation"], "/onboarding")
        self.assertEqual(len(result["submissions"]), 3)
        for state in result["submissions"]:
            self.assertIs(state["quick_setup_completed"], True)
            self.assertNotIn("v5_setup_completed", state)
            self.assertTrue(state["beliefs_enabled"])

    def test_draft_level_remains_available_after_quick_preferences(self):
        with tempfile.TemporaryDirectory() as tmp:
            for state in ({"draft_tier": "enterprise"}, {"quick_setup_completed": True}):
                studio = CommandCenterStudio(Path(tmp).resolve())
                headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                           "X-CompliAhead-CSRF": studio.csrf_token}
                code, _, body = studio.dispatch_request("POST", "/api/autopilot/onboarding-state",
                                                        headers, json.dumps({"state": state}).encode())
                self.assertEqual(code, 200, body)
            saved = json.loads(body)["onboarding_state"]
            self.assertTrue(saved["quick_setup_completed"])
            self.assertEqual(saved["draft_tier"], "enterprise")
            self.assertNotIn("v5_setup_completed", saved)
