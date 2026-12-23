"""Exercise the workflow UI and temporary counters with a local DOM fixture."""
from pathlib import Path
import shutil
import subprocess
import unittest


class WorkflowUITests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node required for Studio UI tests")
    def test_no_background_fetch_and_no_stale_exposure(self):
        script = r"""
const assert = require("node:assert/strict"), vm = require("node:vm"), fs = require("node:fs");
class Node {
  constructor() {this.children=[];}
  append(...nodes) {this.children.push(...nodes);}
  addEventListener(key, handler) {this[key]=handler;}
  querySelectorAll() {return [];}
}
const nodes = new Map();
function get(name) {
  if (!nodes.has(name)) nodes.set(name,new Node());
  return nodes.get(name);
}
const document={getElementById:get, createElement:()=>new Node(), hidden:false};
let calls=0, release, delayed, fail=false, opened, chosen;
const fetch=async(path, opts)=>{
  calls++;
  if (path==="/api/bootstrap-meta") return {ok:true,json:()=>({csrf_token:"fixture"})};
  assert.equal(path,"/api/runtime-status");
  assert.equal(opts.headers["X-CompliAhead-CSRF"],"fixture");
  assert.deepEqual(JSON.parse(opts.body),{action:"check_sources",revision:"demo"});
  if(fail)return {ok:false};
  return {ok:true,json:()=>delayed || reply};
};
const reply={release_check_required:true,revision:"demo",results:{
  youtube:{source:"simulated",status:"responded",matched:1,selected:1},website:{status:"changed"}}};
const window={CompliAheadDestinations:{choose:p=>{chosen=p;}}};
vm.runInNewContext(fs.readFileSync("creator_workflow.js","utf8"),
  {document,window,location:{protocol:"http:"},fetch,AbortSignal,setTimeout:()=>1,clearTimeout(){}});
const api=window.CompliAheadWorkflow;
const data={runtime:"available",scan:"recorded",destinations:{total:0},youtube:{status:"unconfigured"},
  workflow:{revision:"setup",channels:0,websites:0,targets:[]}};
const open=where=>{opened=where;};
(async()=>{
  api.render(data,open);
  assert.equal(get("workflow-check").hidden,true);
  get("workflow-video").click();
  assert.equal(opened,"destinations");
  assert.equal(chosen,"youtube_studio");
  get("workflow-site").click();
  assert.equal(chosen,"website");
  data.destinations.total=2;
  data.workflow={channels:1,websites:1,website_verified:true,targets:["youtube","website"],revision:"demo"};
  api.render(data,open);
  assert.equal(calls,0);
  const check=get("workflow-check"), feedback=get("workflow-result");
  assert.equal(check.hidden,false);
  await check.click();
  assert.match(feedback.textContent,/Simulated YouTube matched 1 of 1/);
  assert.match(feedback.textContent,/Website versions differ/);
  fail=true;
  await check.click();
  assert.match(feedback.textContent,/unconfirmed/);
  assert.doesNotMatch(feedback.textContent,/matched/);
  fail=false;
  delayed=new Promise(r=>{release=r;});
  const first=check.click();
  await new Promise(r=>setImmediate(r));
  await check.click();
  assert.equal(calls,6);
  api.clear();
  release(reply);
  await first;
  assert.equal(feedback.textContent,"");
  assert.equal(get("creator-workflow").hidden,true);
  const [summary,values,note,mark]=get("launch-review").children[0].children;
  api.activity("shortcut");
  api.activity("held");
  mark.click();
  assert.match(values.textContent,/skipped 1 .*Reviews 1 .*Reviews held 1 .*Marked unnecessary 1/);
  mark.click();
  assert.match(values.textContent,/unnecessary 0/);
  api.activity("clear");
  assert.equal(mark.hidden,true);
  assert.equal(calls,6);
})().catch(e=>{console.error(e);process.exitCode=1;});
"""
        static = Path(__file__).resolve().parents[1] / "apps/command_center/static"
        result = subprocess.run(["node", "-e", script], cwd=static, capture_output=True, text=True, timeout=12)
        self.assertEqual(result.returncode, 0, result.stderr)
