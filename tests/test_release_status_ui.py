"""Check the UI against actual Studio status and isolated browser storage."""
from pathlib import Path
import json
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.command_center.server import CommandCenterStudio
from readiness.creator_launch import _call

POPUP = ROOT / "platforms/browser_extension"
STUDIO = ROOT / "apps/command_center/static/compliance_launch.js"


def run_js(program, source, *args):
    subprocess.run(["node", "-e", program, *args], input=source.read_bytes(),
                   check=True, timeout=15, cwd=ROOT)


@unittest.skipUnless(shutil.which("node"), "Node required for local interface tests")
class ReleaseStatusTests(unittest.TestCase):
    def test_browser_preferences_do_not_claim_project_status(self):
        html = (POPUP / "popup.html").read_text()
        self.assertNotIn("Active Compliance Level", html)
        self.assertIn("Browser preference", html)
        for api in ("chrome", "browser"):
            with self.subTest(api=api):
                run_js(r"""
const vm = require("node:vm"), assert = require("node:assert/strict");
const saved = {}, store = {
  async get(d) { return {...d, ...saved}; },
  async set(v) { Object.assign(saved, v); }
};
const context = {module:{exports:{}}, [process.argv[1]]:{storage:{local:store}}};
vm.runInNewContext(require("node:fs").readFileSync(0, "utf8"), context);
const init = context.module.exports.initPopupUi;
let choose;
const button = {getAttribute: () => "skip", addEventListener: (_,fn) => { choose = fn; }};
const nodes = {extComplianceModeBadge:{}, extComplianceNotice:{}, popupStatus:{},
  extCompliancePrompt:{querySelectorAll: () => [button]}};
const doc = {getElementById: id => nodes[id] || null};
(async () => {
  await init(doc);
  assert.equal(nodes.extComplianceModeBadge.textContent, "UNSET");
  assert.equal(nodes.extCompliancePrompt.hidden, true);
  await choose();
  assert.equal(saved.compliahead_compliance_mode, "skip");
  assert.match(nodes.popupStatus.textContent, /browser/i);
  saved.nomos42_plane1_receipts = [{event_type:"CAPTURE"}];
  await init(doc);
  assert.match(nodes.extComplianceNotice.textContent, /Studio/);
  assert.doesNotMatch(nodes.extComplianceNotice.textContent, /active|synthetic|workflow not blocked/i);
  saved.compliahead_compliance_mode = "builder";
  await init(doc);
  store.set = async () => { throw new Error("unavailable"); };
  await choose();
  assert.match(nodes.extComplianceModeBadge.textContent, /BUILDER/);
  assert.match(nodes.popupStatus.textContent, /could not save/i);
  store.get = async () => { throw new Error("unavailable"); };
  await init(doc);
  assert.doesNotMatch(nodes.extComplianceModeBadge.textContent, /BUILDER/);
  assert.match(nodes.popupStatus.textContent, /unavailable/i);
})().catch(e => {console.error(e); process.exitCode=1;});
""", POPUP / "popup.js", api)

    def test_tray_refreshes_shared_level_without_losing_a_local_edit(self):
        run_js(r"""
const vm = require("node:vm"), assert = require("node:assert/strict");
const listeners = {}, el = id => ({hidden:true, addEventListener(k,f){listeners[id+k]=f;},
  setAttribute(){}, removeAttribute(){}, querySelector(){return null;},
  showModal(){this.open=true;}, close(){this.open=false;}});
const modal = el("modal"), apply=el("apply"), change=el("change");
const nodes = {"#compliance-launch-modal":modal, "#confirm-compliance-mode":apply,
  "#compliance-apply-label":el("label"), "#cancel-compliance-mode":el("cancel"),
  "#open-compliance-level":change};
const input = {...el("input"), value:"shield", closest(){return {querySelector(){return {textContent:"Shield"};}};}};
const document={readyState:"complete",querySelector:s=>nodes[s] || null,
  querySelectorAll:()=>[input],addEventListener(k,f){listeners[k]=f;}};
const window={addEventListener(k,f){listeners[k]=f;},dispatchEvent(){}};
let current={ok:true,selected:false,first_launch_required:true,compliance_mode:"builder",
             evaluation:"NOT_EVALUATED",level_revision:"0"}, writes=[];
async function fetch(url,options){
  if(url.endsWith("bootstrap-meta")) return {ok:true,json:async()=>({csrf_token:"fixture"})};
  if(options.method==="POST"){
    const body=JSON.parse(options.body); writes.push(body);
    current={...current,compliance_mode:body.compliance_mode,level_revision:"9999999999999999999"};
  }
  return {ok:true,json:async()=>current};
}
vm.runInNewContext(require("node:fs").readFileSync(0,"utf8"),{document,window,fetch,CustomEvent:class{}});
(async()=>{
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(modal.open,true);
  current={...current,selected:true,first_launch_required:false,compliance_mode:"enterprise",
           level_revision:"1798602233359636000"};
  await listeners.focus();
  assert.equal(modal.open,false);
  assert.equal(window.CompliAheadComplianceMode.getState().compliance_mode,"enterprise");
  assert.equal(writes.length,0);
  listeners.changeclick();
  input.checked=true; listeners.inputchange();
  await listeners.visibilitychange();
  assert.equal(input.checked,true);
  await listeners.applyclick();
  assert.equal(writes.length,1);
  assert.equal(writes[0].level_revision,"1798602233359636000");
  assert.equal(writes[0].compliance_mode,"shield");
})().catch(e=>{console.error(e);process.exitCode=1;});
""", STUDIO)

    def test_project_settings_alone_never_decide_an_action(self):
        with tempfile.TemporaryDirectory() as folder:
            studio = CommandCenterStudio(Path(folder).resolve(), origin="http://localhost:8432")
            status = _call(studio, "compliance-mode")
            self.assertEqual(status["evaluation"], "NOT_EVALUATED")
            run_js(r"""
const vm = require("node:vm"), assert = require("node:assert/strict");
const payload = JSON.parse(process.argv[1]);
const label={}, level={}, listeners={}, result={children:[],setAttribute(){},removeAttribute(){},
  appendChild(child){this.children.push(child);},get firstChild(){return this.children[0];},
  removeChild(){this.children.shift();}};
const elements={"#compliance-readiness-label":label,"#compliance-mode-readout":level,
  "#gate-check-cmd":{value:"git push",addEventListener(k,f){listeners[k]=f;}},
  "#gate-check-result":result, "#run-gate-check":{ addEventListener(k,f){listeners[k]=f;} }};
const document={readyState:"complete",querySelector:s=>elements[s] || null, querySelectorAll:()=>[],
  addEventListener(){},createElement:()=>({children:[],appendChild(child){this.children.push(child);}})};
let online=true, response={ok:true,allowed:true,blocked:false,compliance_mode:"builder",
  evaluation:"preview",is_publishing_command:true,
  blocking_reasons:[],notifications:[],educational_guidance:[]};
const window={};
async function fetch(route){
  if(!online) throw new Error("offline");
  if(route.endsWith("bootstrap-meta"))return {ok:true,json:async()=>({csrf_token:"fixture"})};
  return {ok:true, json:async()=>route.endsWith("evaluate") ? response : payload};
}
vm.runInNewContext(require("node:fs").readFileSync(0,"utf8"), {document,window,fetch});
const tick=()=>new Promise(resolve=>setImmediate(resolve));
(async()=>{
  await tick();
  assert.match(label.textContent,/not checked/i);
  assert.doesNotMatch(label.textContent,/gated|ready|allowed/i);
  listeners.click();await tick();
  assert.match(JSON.stringify(result.children),/ALLOWED/);
  listeners.input();
  assert.equal(result.hidden,true);
  assert.match(label.textContent,/not checked/i);
  const valid=response;
  response={...valid,is_publishing_command:false,evaluation:"NOT_A_RELEASE"};
  listeners.click();await tick();
  assert.match(label.textContent,/NO RELEASE DETECTED/);
  response={...valid,allowed:false,blocked:true,blocking_reasons:["PROJECT"]};
  listeners.click();await tick();
  assert.match(label.textContent,/BLOCKED/);
  response={...valid,compliance_mode:"skip"};
  listeners.click();await tick();
  assert.match(label.textContent,/unavailable/i);
  response={...valid,blocking_reasons:["PROJECT"]};
  listeners.click();await tick();
  assert.match(label.textContent,/unavailable/i);
  let resolve;
  response=new Promise(r=>{resolve=r;});
  listeners.click();await tick();
  listeners.input();resolve(valid);await tick();
  assert.equal(result.hidden,true);
  assert.match(label.textContent,/not checked/i);
  response={allowed:"false"};
  listeners.click();await tick();
  assert.doesNotMatch(JSON.stringify(result.children),/ALLOWED/);
  assert.match(JSON.stringify(result.children),/error|unavailable/i);
  online=false;
  await window.CompliAheadComplianceMode.reload();
  assert.match(label.textContent,/unavailable/i);
  assert.equal(window.CompliAheadComplianceMode.getState(),null);
})().catch(e=>{console.error(e);process.exitCode=1;});
""", STUDIO, json.dumps(status))
