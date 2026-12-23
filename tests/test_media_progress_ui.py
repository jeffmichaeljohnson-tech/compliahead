"""Check quiet updates without timers, project contents or browser storage."""
from pathlib import Path
import shutil
import subprocess
import unittest


class ProgressUITests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node required")
    def test_updates_do_not_repeat_identical_announcements(self):
        static = Path(__file__).resolve().parents[1] / "apps/command_center/static"
        script = """
const vm=require("node:vm"),fs=require("node:fs"),assert=require("node:assert/strict");
const window={},nodes={};
const events=[];
const document={dispatchEvent:event=>events.push(event.type),getElementById:id=>nodes[id] ||= {writes:0,value:"",
 set textContent(value){this.value=value;this.writes++}, get textContent(){return this.value}}};
vm.runInNewContext(fs.readFileSync("media_progress.js","utf8"),{document,window,Event});
const {render,clear}=window.CompliAheadProgress;
const note=nodes["media-progress-notice"], button=nodes["media-progress-review"];
const base={state:"checked",files:7,prepared:5,review:0,pending:0,checked:1234};
let destination;
const open=target=>destination=target;
render(base,open);
assert.equal(note.writes,0);assert.equal(button.hidden,true);
render({...base,state:"indexing",pending:3,prepared:0},open);
assert.match(nodes["media-progress-detail"].value,/3 checks pending/);
assert.equal(note.writes,0);
render({...base,review:2},open);
assert.match(note.value,/2 files need/);
render({...base,review:2,checked:1934},open);
assert.equal(note.writes,1);assert.equal(button.hidden,false);
let before=events.length;
render({...base,review:2,checked:1994},open);
assert.equal(events.length,before);
render({...base,review:2,checked:1994,revision:"f".repeat(64)},open);
assert.equal(events.length,before+1);
before=events.length;
button.onclick();assert.equal(destination,"media");
render(base,open);assert.equal(note.value,"");assert.equal(button.onclick,null);
assert.equal(events.length,before+1);
assert.equal(events.at(-1),"compliahead-inventory-changed");
render({state:"stale"},open);button.onclick();assert.equal(destination,"worker");
render({...base,files:"<sample>"},open);
assert.doesNotMatch(nodes["media-progress-detail"].value,/sample/);
clear();assert.equal(nodes["media-progress"].hidden,true);assert.equal(button.onclick,null);
"""
        result = subprocess.run(["node","-e",script],cwd=static,capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr)
