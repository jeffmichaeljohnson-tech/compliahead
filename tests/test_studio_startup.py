"""Exercise the packaged navigation logic with synthetic tabs and no network."""
from pathlib import Path
import shutil
import subprocess
import unittest

STATIC = Path(__file__).resolve().parents[1] / "apps/command_center/static"

NAV = r"""
const fs = require("node:fs"), vm = require("node:vm"), assert = require("node:assert/strict");
const code = fs.readFileSync("app.js", "utf8");
function mount(search, slotPresent=true) {
  const ids = new Map(), frames = [];
  const panelIds = ["tab-readiness", "tab-simulator"];
  const panels = panelIds.map(id => {
    const panel = {classList: new Set()};
    panel.classList.remove = panel.classList.delete;
    ids.set(id, panel);
    return panel;
  });
  const links = panelIds.map(id => ({
    classList: { add(){}, remove(){} }, getAttribute(){return id;}, setAttribute(){},
    addEventListener(ev, fn){ this[ev] = fn; }
  }));
  ids.set("view-advanced-studio", {classList: {contains(){return true;}}});
  if (slotPresent) ids.set("mcp-widget-slot", {appendChild(frame){
    assert.equal(frame.type, "iframe");
    assert.equal(frame.src, "/widget/mcp-app");
    assert.ok(frame.title);
    assert.equal(frame.id, "mcp-widget-embed");
    frames.push(frame);
    ids.set(frame.id, frame);
  }});
  const document = {
    readyState: "complete", getElementById: id => ids.get(id),
    querySelector: sel => links.find(btn => sel.includes('"' + btn.getAttribute() + '"')),
    querySelectorAll: sel => sel === ".nav-item" ? links : sel === ".tab-panel" ? panels : [],
    createElement: type => ({type})
  };
  vm.runInNewContext(code, {document, window:{location:{search}}, URLSearchParams, setInterval(){}});
  return {links, frames};
}
for (const query of ["", "?tab=readiness", "?tab=unknown", "?tab=tab-simulator.other"]) {
  const {links, frames} = mount(query);
  assert.equal(frames.length, 0);
  links[0].click();
  assert.equal(frames.length, 0);
  links[1].click();
  links[0].click();
  links[1].click();
  assert.equal(frames.length, 1);
}
for (const query of ["?tab=inchat", "?tab=tab-simulator"]) {
  assert.equal(mount(query).frames.length, 1);
  assert.equal(mount(query, false).frames.length, 0);
}
"""


class StartupTests(unittest.TestCase):
    def test_initial_page_has_no_background_frame(self):
        html = (STATIC / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("<iframe", html.lower())
        self.assertEqual(html.count('id="mcp-widget-slot"'), 1)
        self.assertIn('data-tab="tab-simulator"', html)

    @unittest.skipUnless(shutil.which("node"), "Node required for navigation checks")
    def test_simulator_only_mounts_on_demand_and_once(self):
        subprocess.run(["node", "-e", NAV], cwd=STATIC, check=True, timeout=10)
