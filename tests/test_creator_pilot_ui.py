"""No network, storage, drafts or user identifiers in the pilot's event API."""
from pathlib import Path
import shutil
import subprocess
import unittest


class PilotUITests(unittest.TestCase):
    def test_pilot_available_before_workflow_or_scan(self):
        from html.parser import HTMLParser

        class Sections(HTMLParser):
            def __init__(self):
                super().__init__()
                self.parents = []
                self.before_scan = False

            def handle_starttag(self, tag, attrs):
                name = dict(attrs).get("id")
                if tag == "div":
                    self.parents.append(name)
                if name == "creator-pilot":
                    self.before_scan = "creator-workflow" not in self.parents

            def handle_endtag(self, tag):
                if tag == "div":
                    self.parents.pop()

        page = Sections()
        page.feed((Path(__file__).resolve().parents[1] / "apps/command_center/static/index.html").read_text(encoding="utf-8"))
        self.assertTrue(page.before_scan)

    @unittest.skipUnless(shutil.which("node"), "Node required for Studio UI tests")
    def test_opt_in_late_events_and_local_counts(self):
        script = r"""
const assert = require("node:assert/strict"), vm = require("node:vm"), fs = require("node:fs");
const nodes = new Map();
function get(id) {
  if (!nodes.has(id)) nodes.set(id,{addEventListener(k,f){this[k]=f;}});
  return nodes.get(id);
}
const window = get("window");
let now = 0;
vm.runInNewContext(fs.readFileSync("creator_pilot.js","utf8"),{
  document:{getElementById:get}, window, location:{protocol:"http:"}, performance:{now:()=>now}});
const {begin,event} = window.CompliAheadPilot;
assert.strictEqual(get("creator-pilot").hidden,false);
const toggle = get("pilot-toggle"), stats = get("pilot-reviews"), source = get("pilot-sources");
assert.equal(begin("review"),undefined);
toggle.click();
event("mark",true);
assert.match(stats.textContent,/unnecessary 0/);
event("edit"); event("edit");
const measure = begin("review");
now = 104;
measure({passed:1,held:1,copies:2,previews:1});
measure({passed:1,held:1,copies:2,previews:1});
event("mark",true); event("mark",true);
assert.match(stats.textContent,/Reviews 1 .*Held 1 .*Mixed 1 .*unnecessary 1/);
assert.match(get("pilot-effort").textContent,/edit 1 .*104 ms/);
event("mark",false); event("undo");
begin("download")();
assert.match(get("pilot-credits").textContent,/Working previews 1 .*Credit copies 2 .*undone 1 .*prepared 1/);
begin("review")();
assert.match(stats.textContent,/unnecessary 0 .*Errors 1/);
begin("sources")({youtube:"simulated",website:"different"});
assert.match(source.textContent,/YouTube · simulated .*Website · live difference/);
begin("sources")({youtube:"unexpected data",extra:"ignore"});
assert.equal(source.textContent,"YouTube · unconfirmed");
const old = begin("sources"), review = begin("review");
toggle.click();
assert.equal(begin("sources"),undefined);
toggle.click();
old({youtube:"matched"});
review({passed:1,held:1,copies:2});
assert.match(stats.textContent,/Reviews 0/);
assert.match(source.textContent,/No source checks/);
begin("sources")({website:"matched"});
assert.match(source.textContent,/live match/);
get("pilot-clear").click();
assert.equal(source.textContent,"");
assert.equal(get("pilot-report").hidden,true);
toggle.click();
window.pagehide();
assert.equal(stats.textContent,"");
assert.equal(begin("review"),undefined);
"""
        static = Path(__file__).resolve().parents[1] / "apps/command_center/static"
        result = subprocess.run(["node", "-e", script], cwd=static, capture_output=True, encoding="utf-8", timeout=12)
        self.assertEqual(result.returncode, 0, result.stderr)
