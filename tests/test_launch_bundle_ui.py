"""No automatic download, overlapping checks or actions from a stale review."""
from pathlib import Path
import shutil
import subprocess
import unittest


class BundleUITests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node required for Studio UI tests")
    def test_recheck_and_scoped_choices(self):
        script = r"""
const assert=require("node:assert/strict"),vm=require("node:vm"),fs=require("node:fs");
class Node {
  constructor(tag){this.tag=tag;this.children=[];this.isConnected=true;}
  append(...items){this.children.push(...items);}
  addEventListener(k,f){this[k]=f;}
  set innerHTML(v){throw Error("Use plain text");}
}
const window={},document={createElement:n=>new Node(n)};
let tick;
vm.runInNewContext(fs.readFileSync("launch_bundle.js","utf8"),{
  window,document,setTimeout:(fn,delay)=>{assert.equal(delay,30000);tick=fn;return 1;},clearTimeout(){}});
const {watch,controls}=window.CompliAheadBundles;
(async()=>{
  let reads=0,changes=0,failed=0,visible=false,done;
  const w=watch(()=>{reads++;return new Promise(resolve=>done=resolve);},
                ()=>changes++,()=>failed++,()=>visible);
  await tick();assert.equal(reads,0);
  visible=true;
  const r=tick();await w.refresh();assert.equal(reads,1);
  done({});await r;assert.equal(changes,1);
  const next=tick();w.stop();done({});await next;assert.equal(changes,1);
  const broken=watch(async()=>{throw Error();},()=>changes++,()=>failed++,()=>true);
  await tick();broken.stop();assert.equal(failed,1);
  const row={bundle:{swaps:[{original:"a",replacement:"<b>"}],credits:["<sample>"],count:2,remembered:false}};
  let actions=[],paused=false,refresh=false;
  const ui=()=>controls(row,async action=>{actions.push(action);return {preview_only:true,remembered:action==="remember"};},
    value=>{refresh=value;},()=>new Node("download"),value=>paused=value,paused);
  const choose=(box,label)=>box.children.find(n=>n.textContent===label).click();
  let box=ui();assert.equal(actions.length,0);assert.equal(box.children[1].textContent,"a → <b>");
  await choose(box,"Remember these choices");assert.equal(refresh,true);
  row.bundle.remembered=true;
  choose(ui(),"Undo alternatives");assert.equal(paused,true);
  assert.ok(!ui().children.some(x=>x.tag==="download"));
  await choose(ui(),"Forget choices");assert.deepEqual(actions,["remember","forget"]);
  choose(ui(),"Restore alternatives");assert.equal(paused,false);
})().catch(e=>{console.error(e);process.exitCode=1;});
"""
        static = Path(__file__).resolve().parents[1] / "apps/command_center/static"
        result = subprocess.run(["node", "-e", script], cwd=static, capture_output=True, text=True, timeout=12)
        self.assertEqual(result.returncode, 0, result.stderr)
