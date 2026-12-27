"""Exercise the actual Studio picker with in-memory settings and no workspace writes."""
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import sys
import json

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.command_center.server import CommandCenterStudio
from apps.autopilot.binder_organizer import AutopilotOrganizer

STATIC = Path(__file__).resolve().parents[1] / "apps/command_center/static"
MAC = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
BROWSER = str(MAC) if MAC.is_file() else shutil.which("chromium") or shutil.which("google-chrome")
LINUX_CHROME_FLAGS = ["--no-sandbox", "--disable-dev-shm-usage"] if sys.platform.startswith("linux") else []

class LevelPersistenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.studio = CommandCenterStudio(Path(tmp.name).resolve())

    def request(self, route, payload=None, expected=200):
        headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                   "X-CompliAhead-CSRF": self.studio.csrf_token}
        code, _, body = self.studio.dispatch_request(
            "POST" if payload else "GET", "/api/" + route, headers, json.dumps(payload).encode() if payload else b"")
        self.assertEqual(code, expected)
        return json.loads(body)

    def select_level(self, mode, expected=200):
        return self.request("compliance-mode", {"compliance_mode": mode}, expected)

    def test_picker_change_during_scan_takes_precedence(self):
        scan = AutopilotOrganizer._scan

        def change_level(organizer):
            result = scan(organizer)
            self.select_level("emergency")
            return result

        with patch.object(AutopilotOrganizer, "_scan", change_level):
            self.request("autopilot/onboard-install", {"watch_scope": "all_files", "scale": "startup"})
        self.assertEqual(self.request("autopilot/status")["onboarding_state"]["compliance_mode"], "emergency")

    def test_team_suggestion_moves_until_a_level_is_chosen(self):
        def setup(scale):
            return self.request("autopilot/onboard-install", {"watch_scope": "all_files", "scale": scale})

        self.assertEqual(setup("startup")["covenant_preview"]["compliance_tier"], "builder")
        self.assertIsNone(self.request("autopilot/status")["selected_compliance_mode"])
        self.assertEqual(setup("enterprise")["covenant_preview"]["compliance_tier"], "enterprise")
        self.select_level("builder")
        self.assertEqual(setup("enterprise")["covenant_preview"]["compliance_tier"], "builder")

    def test_unconfirmed_level_is_not_reported_saved(self):
        self.select_level("builder")
        with patch("apps.command_center.compliance_mode_routes.save_workspace_compliance_mode"):
            self.assertFalse(self.select_level("emergency", 409)["ok"])


SCENARIO = """
const writes = [];
let saved = 'shield';
let fail = false;
let mismatch = false;
const changes = [];
window.addEventListener('compliahead:compliance-mode-changed', e=>changes.push(e.detail.compliance_mode));
window.fetch = async (path, init = {}) => {
  if (path === '/api/bootstrap-meta') return {ok:true, json:async()=>({csrf_token:'fixture'})};
  if (path !== '/api/compliance-mode') throw Error('Unexpected request');
  if (init.method === 'POST') {
    if (mismatch) return {ok:true,json:async()=>({ok:true, selected:true, compliance_mode:'builder',
      first_launch_required:false, evaluation:'NOT_EVALUATED'})};
    if (fail) return {ok:false,json:async()=>({})};
    saved = JSON.parse(init.body).compliance_mode;
    writes.push(saved);
  }
  return {ok:true, json:async()=>({ok:true, compliance_mode:saved,
    selected:!!writes.length, first_launch_required:!writes.length, evaluation:'NOT_EVALUATED'})};
};
window.addEventListener('load', async () => {
  const find = sel => document.querySelector(sel);
  const options = [...document.querySelectorAll('#compliance-mode-options input[type=radio]')];
  const tick = () => new Promise(resolve=>setTimeout(resolve,25));
  const check = (ok,msg) => { if(!ok) throw Error(msg); };
  const apply = find('#confirm-compliance-mode');
  const modal = find('#compliance-launch-modal');
  const open = find('#open-compliance-level');
  try {
    await tick();
    check(options.map(el=>el.value).join() === 'emergency,enterprise,builder,shield,skip','order');
    check(modal.open && options[3].checked && document.activeElement===options[3],'initial focus');
    const bounds = apply.getBoundingClientRect();
    check(bounds.height>0 && bounds.bottom<=innerHeight && bounds.left>=0 && bounds.right<=innerWidth,'action');
    check(modal.scrollWidth<=modal.clientWidth,'width');
    options[0].closest('label').click();
    check(apply.textContent.trim()==='Apply Release Control','tier 4 action');
    for (const option of options) {
      option.closest('label').click();
      const name = option.closest('label').querySelector('strong').textContent;
      check(option.checked && apply.textContent.includes(name) && writes.length===0,'selection');
    }
    apply.click();
    apply.click();
    await tick();
    check(!modal.open && writes.join()==='skip','explicit save');
    open.click();
    options[0].click();
    find('#cancel-compliance-mode').click();
    open.click();
    check(options[4].checked && writes.length===1,'cancel');
    options[0].click();
    apply.click();
    await tick();
    check(saved==='emergency' && find('#compliance-mode-readout').textContent==='Tier 4 · Release Control','tier 4 saved label');
    open.click();
    fail = true;
    options[2].click();
    apply.click();
    await tick();
    check(modal.open && !apply.disabled && !find('#compliance-launch-error').hidden,'retry');
    check(options[0].checked && writes.length===2,'saved state');
    fail = false;
    mismatch = true;
    options[3].click();
    apply.click();
    await tick();
    check(modal.open && !find('#compliance-launch-error').hidden,'mismatched response accepted');
    check(options[0].checked && changes.join()==='skip,emergency','unconfirmed change event');
    mismatch = false;
    options[3].click();
    apply.click();
    await tick();
    check(!modal.open && changes.join()==='skip,emergency,shield','retry failed');
    document.body.dataset.result='pass';
  } catch (e) { document.body.dataset.result=e.message; }
});
"""


@unittest.skipUnless(BROWSER, "Local Chromium or Chrome required")
class StudioLevelPickerTests(unittest.TestCase):
    def test_order_layout_and_confirmation(self):
        page = (STATIC / "os_layer.html").read_text(encoding="utf-8")
        modal = re.search(r'<dialog[^>]+id="compliance-launch-modal".*?</dialog>', page, re.S)
        self.assertIsNotNone(modal)
        css = "\n".join((STATIC / name).read_text(encoding="utf-8") for name in
                        ("brand-tokens.css", "os_layer.css", "compliance_launch.css"))
        script = (STATIC / "compliance_launch.js").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as folder:
            fixture = Path(folder) / "selector.html"
            fixture.write_text(
                '<!doctype html><meta charset="utf-8"><style>' + css + '</style>'
                '<body><span id="compliance-mode-readout"></span><button id="open-compliance-level">Change level</button>' +
                modal.group() + '<script>' + SCENARIO + '\n' + script + '</script>', encoding="utf-8")
            for size in ("390,640", "1360,880"):
                with self.subTest(size=size):
                    result = subprocess.run([
                        BROWSER, "--headless=new", *LINUX_CHROME_FLAGS, "--disable-background-networking", "--disable-sync",
                        "--disable-extensions", "--no-first-run", "--no-default-browser-check",
                        "--use-mock-keychain", "--user-data-dir=" + str(Path(folder) / size),
                        "--window-size=" + size, "--virtual-time-budget=2200", "--dump-dom", fixture.as_uri()
                    ], capture_output=True, text=True, timeout=45, check=True)
                    outcome = re.search(r'<body[^>]*data-result="([^"]+)"', result.stdout)
                    self.assertIsNotNone(outcome, "Picker did not complete")
                    self.assertEqual(outcome[1], "pass")
