"""Exercise both Studio sign-in forms with local DOM and transport fixtures."""
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap.youtube_monitor import NOTICE_REVISION


class YouTubeConsentUITests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node required")
    def test_separate_choices_reset_and_no_automatic_sign_in(self):
        static = Path(__file__).resolve().parents[1] / "apps/command_center/static"
        script = r"""
const fs = require("node:fs"), vm = require("node:vm"), assert = require("node:assert/strict");
class Node {
  constructor(tag) {
    this.tag = tag; this.value = ""; this.children = []; this.files = [];
    this.checked = false; this.classList = {toggle(){}};
  }
  get firstChild() { return this.children[0]; }
  get options() { return this.children; }
  append(...items) { this.children.push(...items); }
  replaceChildren(...items) { this.children = items; }
  addEventListener(event, handler) { this[event] = handler; }
  setAttribute() {}
  removeAttribute() {}
  closest() { return null; }
  set innerHTML(_) { throw Error("Expected text only"); }
}
const connections = new Node("section"), monitor = new Node("section");
const posted = [], navigations = [], restores = [];
let allowRedirect = false;
const document = {
  getElementById: id => ({"creator-connections":connections, "live-monitor":monitor})[id],
  createElement: tag => new Node(tag), addEventListener() {}, dispatchEvent(){}
};
const window = {
  location: { assign: url => navigations.push(url) },
  addEventListener(type, handler) { if (type === "pageshow") restores.push(handler); },
  createMonitorReview: () => ({review:new Node("div"), renderSetup(){}, renderActions(){}})
};
const fetch = async (path, options) => {
  if (options.body) {
    posted.push([path,JSON.parse(options.body)]);
    if (allowRedirect) return {ok:true,status:200,json:async()=>({url:"https://accounts.google.com/o/oauth2/v2/auth"})};
    return {ok:false,status:403,json:async()=>({})};
  }
  const data = {
    "/api/connections": {providers:[],accounts:[],evidence:[],youtube:"idle"},
    "/api/live-monitor": {configured:false, revision:null, site:null, websites:[],
      federal:{enabled:false,new:[],rules:[],status:"off"},youtube:{status:"off"}},
    "/api/bootstrap-meta": {csrf_token:"fixture"}
  }[path];
  assert.ok(data,path);
  return {ok:true,json:async()=>data};
};
const env = {document,window,fetch,clearTimeout,URL,CustomEvent:class {},MutationObserver:class {observe(){}}};
for(const file of ["connections.js","live_monitor.js"]) vm.runInNewContext(fs.readFileSync(file,"utf8"),env);
function walk(n) { return n?.tag ? [n,...n.children.flatMap(walk)] : []; }
const tick=()=>new Promise(resolve=>setImmediate(resolve));
const restore=()=>restores.forEach(fn=>fn({persisted:true}));
(async()=>{
  await tick();
  const expected = {action:"youtube_start",privacy_accepted:true,notice_revision:process.argv[1]};
  for (const panel of [connections, monitor]) {
    const links = walk(panel).filter(n=>n.tag==="a");
    for (const href of ["https://compliahead.org/privacy#youtube", "https://compliahead.org/terms#services",
        "https://www.youtube.com/t/terms", "https://policies.google.com/privacy",
        "https://security.google.com/settings/security/permissions"]) {
      assert.ok(links.some(n=>n.href===href && n.rel==="noopener noreferrer"),href);
    }
  }
  const one=walk(connections).find(n=>n.className==="youtube-agreement").firstChild;
  const find=walk(connections).find(n=>n.textContent==="Find my YouTube channels");
  const start=walk(monitor).find(n=>n.textContent==="Continue to Google");
  const form=walk(monitor).find(n=>n.tag==="form" && n.children.includes(start));
  const [privacy,authorize]=walk(form).filter(n=>n.tag==="input");
  const submit=()=>form.submit({preventDefault(){}});
  assert.ok(find.disabled && start.disabled);
  await find.click(); submit();
  one.checked=true; one.change();
  assert.ok(!find.disabled && start.disabled);
  authorize.checked=true; form.change(); submit();
  assert.ok(start.disabled);
  authorize.checked=false; privacy.checked=true; form.change(); submit();
  assert.ok(start.disabled);
  authorize.checked=true; form.change();
  assert.ok(!start.disabled);
  restore();
  assert.ok(!one.checked && !privacy.checked && !authorize.checked && find.disabled && start.disabled);
  await tick(); assert.equal(posted.length,0);
  one.checked=true; one.change(); await find.click();
  assert.ok(!one.checked && find.disabled);
  await find.click();
  assert.deepEqual(posted,[["/api/connections",expected]]);
  authorize.checked=true; privacy.checked=true; form.change(); submit();
  await tick(); submit(); await tick();
  assert.ok(!privacy.checked && !authorize.checked && start.disabled);
  assert.deepEqual(posted,[["/api/connections",expected],
      ["/api/live-monitor",{...expected,revision:null,authorized:true}]]);
  assert.deepEqual(navigations,[]);
  allowRedirect=true;
  one.checked=true; one.change(); await find.click();
  assert.equal(navigations.length,1);
  restore();
  assert.ok(!one.checked && !one.disabled && find.disabled);
  await find.click(); assert.equal(navigations.length,1);
})().catch(e=>{console.error(e);process.exitCode=1});
"""
        subprocess.run(["node", "-e", script, NOTICE_REVISION], cwd=static, timeout=15, check=True)
