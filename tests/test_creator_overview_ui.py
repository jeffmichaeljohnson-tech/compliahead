"""Client refresh, focus, navigation and error states in a small offline DOM."""
from pathlib import Path
import shutil
import subprocess
import unittest

STATIC = Path(__file__).resolve().parents[1] / "apps/command_center/static"


class OverviewUITests(unittest.TestCase):
    def test_first_scan_controls_use_explicit_project_paths(self):
        page = (STATIC / "index.html").read_text(encoding="utf-8")
        source = (STATIC / "onboarding.js").read_text(encoding="utf-8")
        self.assertIn('id="first-scan" hidden', page)
        self.assertNotIn('class="ca-folder-chip selected"', page)
        self.assertIn('id="ca-folder-path"', page)
        self.assertNotIn("showDirectoryPicker", source)
        self.assertNotIn("EXTRA_FOLDERS", source)
        self.assertIn('first_scope: scope', source)
        self.assertRegex(source, r'byId\("first-scan"\)\.hidden\s*=\s*\w+\??\.can_start_scan\s*!==\s*true\b')
        self.assertIn('id="overview-stamp" role="status"', page)

    @unittest.skipUnless(shutil.which("node"), "Node required for client tests")
    def test_summary_is_passive_and_clears_on_failure(self):
        script = r"""
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
class Node {
  constructor() {
    this.children = []; this.data = {}; this.dataset = {};
    this.classList = {contains: name => this.data[name] === true};
  }
  append(...items) { this.children.push(...items); }
  prepend(el) { el.parentElement = this; }
  replaceChildren(...items) { this.children = items; }
  addEventListener(name, cb) { this[name] = cb; }
  focus() { document.activeElement = this; }
}
const nodes = new Map();
const get = name => {
  if (!nodes.has(name)) nodes.set(name, new Node());
  return nodes.get(name);
};
const document = new Node(), window = new Node();
document.getElementById = get;
document.createElement = () => new Node();
const data = {destinations:{source:"simulated",total:1,status:"review",
  platforms:[{label:"Video",states:{expired:1}}]}, credits:{review:1,prepared:2},
  policy:{status:"NOT_CONFIGURED"}, youtube:{status:"unconfigured"}, website:"off", federal:"off",
  release_check_required:true, scan:"selected", sessions:0, checked_at:2000, next_step:"destinations"};
let requests = 0, fail = false, delayed;
const fetch = async (path, opts) => {
  ++requests;
  if (path === "/api/bootstrap-meta") return {ok:true,json:()=>({csrf_token:"test"})};
  assert.equal(path,"/api/runtime-status");
  assert.equal(opts.headers["X-CompliAhead-CSRF"],"test");
  assert.deepEqual(JSON.parse(opts.body),{action:"overview"});
  if (fail) return {ok:false};
  return {ok:true,json:()=>delayed || data};
};
vm.runInNewContext(fs.readFileSync("creator_overview.js","utf8"),
  {window,document,location:{protocol:"http:"},fetch,setTimeout:()=>1,clearTimeout(){},AbortSignal});
(async () => {
  const {refresh} = window.CompliAheadOverview;
  document.hidden = true;
  await refresh();
  assert.equal(requests,0);
  document.hidden = false;
  await refresh();
  const grid = get("overview-grid"), next = get("overview-next");
  assert.equal(grid.children.length,6);
  assert.match(grid.children[2].children[1].textContent,/Simulated/);
  const sources = get("overview-sources").children.map(el => el.textContent);
  assert.match(sources[0],/Simulated account · Video · 1 Expired/);
  assert.ok(sources.includes("YouTube API monitoring · Not configured"));
  assert.ok(sources.includes("Website policy monitoring · Off"));
  assert.equal(next.textContent,"Review destinations");
  grid.children[1].focus();
  await refresh();
  assert.equal(document.activeElement,grid.children[1]);
  get("view-organizer").data["is-hidden"] = true;
  await refresh();
  assert.equal(requests,4);
  get("tab-readiness").data.active = true;
  let resume;
  delayed = new Promise(resolve=>{resume=resolve});
  const old = refresh();
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(get("creator-overview").parentElement,get("tab-readiness"));
  fail = true;
  await refresh();
  resume(data);
  await old;
  assert.equal(grid.children.length,0);
  assert.equal(get("overview-sources").children.length,0);
  assert.equal(next.hidden,true);
  assert.match(get("overview-stamp").textContent,/unknown/);
  let savedReads = 0;
  window.CompliAheadOnboarding = {refreshSavedScan() { savedReads++; }};
  await get("overview-refresh").click();
  assert.equal(savedReads,0); // Advanced Studio
  get("view-organizer").data["is-hidden"] = false;
  await get("overview-refresh").click();
  assert.equal(savedReads,1);
  document.hidden = true;
  document.visibilitychange();
  assert.equal(savedReads,1);
  document.hidden = false;
  document.visibilitychange();
  assert.equal(savedReads,2);
  await window.pageshow();
  assert.equal(savedReads,3);
})().catch(error=>{console.error(error);process.exitCode=1});
"""
        result = subprocess.run(["node", "-e", script], cwd=STATIC, capture_output=True, encoding="utf-8", timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
