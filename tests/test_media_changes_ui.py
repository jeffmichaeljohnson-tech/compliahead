"""Exercise the shipped picker and the media library refresh handlers in Node."""
from pathlib import Path
import shutil
import subprocess
import unittest


@unittest.skipUnless(shutil.which("node"), "Node required for Studio tests")
class ChangeUITests(unittest.TestCase):
    def run_js(self, source):
        static = Path(__file__).resolve().parents[1] / "apps/command_center/static"
        script = """
const fs=require("node:fs"), vm=require("node:vm"), assert=require("node:assert/strict");
const window={};
const run=(file,extras={})=>vm.runInNewContext(fs.readFileSync(file,"utf8"),{window,...extras});
run("media_changes.js");
const {sync,reconcile}=window.CompliAheadMediaChanges;
const a="a".repeat(64), b="b".repeat(64), c="c".repeat(64);
const data={media:{revision:c,status:"ready"},status:"ready",files:[{id:a,label:"a"},{id:c,label:"b"}]};
(async()=>{
""" + source + """
})().catch(error=>{console.error(error);process.exitCode=1});
"""
        result = subprocess.run(["node", "-e", script], cwd=static, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_new_files_never_inherit_selection(self):
        self.run_js("""
const keep=reconcile(data,b,[a]);
assert.equal(keep.kept.join(),a);
assert.equal(keep.lost,false);
assert.equal(keep.changed,true);
const replaced=reconcile(data,b,[a,b]);
assert.equal(replaced.kept.join(),a);
assert.equal(replaced.lost,true);
assert.equal(reconcile(data,c,[]).changed,false);
assert.throws(()=>reconcile({...data,files:[data.files[0],data.files[0]]},c,[]));
assert.throws(()=>reconcile({...data,status:"partial"},c,[]));
""")

    def test_late_edits_and_moving_inventory(self):
        self.run_js("""
let calls=0;
const read=async()=>{calls++;return data};
assert.equal(await sync(data.media,c,read,()=>true),null);
assert.equal(calls,0);
assert.equal(await sync(data.media,b,read,()=>true),data);
assert.equal(await sync(data.media,b,read,()=>false),null);
await assert.rejects(sync({...data.media,revision:a},b,read,()=>true));
await assert.rejects(sync({revision:a},b,read,()=>true));
""")

    def test_media_refresh_waits_for_open_form(self):
        self.run_js("""
let calls=0, open=true, focus=true;
const listeners={},events={};
class Node {
  append(){}
  setAttribute(){}
  addEventListener(k,f){events[k]=f}
  replaceChildren(){}
  contains(){return focus}
  querySelector(){return open}
  closest(){return null}
}
const panel=new Node();
const document={hidden:true, getElementById:id=>id==="project-media" ? panel:null,
 createElement:()=>new Node(),addEventListener:(k,f)=>{listeners[k]=f}};
run("media_library.js",{document,queueMicrotask,clearTimeout,
 fetch:async()=>{calls++;return {ok:false}}});
document.hidden=false;
listeners["compliahead-inventory-changed"]();
assert.equal(calls,0);
focus=false;events.focusout();await Promise.resolve();
assert.equal(calls,0);
open=false;events.toggle();await Promise.resolve();
assert.equal(calls,1);
""")
