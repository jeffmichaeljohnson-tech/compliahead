"""Check local undo, restore, stale buttons and explicit download."""
from pathlib import Path
import shutil
import subprocess
import unittest


class CorrectionUITests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node required")
    def test_controls(self):
        static = Path(__file__).resolve().parents[1] / "apps/command_center/static"
        script = """
const vm=require("node:vm"),fs=require("node:fs"),assert=require("node:assert/strict");
const window={},events=[];
vm.runInNewContext(fs.readFileSync("media_corrections.js","utf8"),{window});
const el=(type,text)=>({text,children:[],isConnected:true,append(...items){this.children.push(...items)},
    replaceChildren(){this.children=[]}});
const button=(text,click)=>({text,click});
const show=(revision,paused=false)=>window.CompliAheadCorrections.controls(
    {correction:{revision,paused,kind:"credit",path:"other.wav",credits:["New wording"]}},el,button,
    (action,data)=>events.push([action,data.revision]),[]);
const box=show("one");
assert.equal(box.children[2].text,"New wording");
box.children[4].click();
const paused=show("two",true);
assert.equal(paused.children.length,2);
assert.equal(paused.children[1].text,"Restore correction");
paused.children[1].click();
const restored=show("three");
restored.children[3].click();
restored.isConnected=false;
restored.children[3].click();
assert.deepEqual(events,[["pause","one"],["resume","two"],["correction","three"]]);
window.CompliAheadCorrections.history(box,[{kind:"credit",prepared:12,path:"<test>.wav"}],el);
assert.match(box.children[2].text,/<test>.wav/);
window.CompliAheadCorrections.history(box,[],el);
assert.equal(box.hidden,true);
assert.equal(box.children.length,0);
"""
        subprocess.run(["node", "-e", script], check=True, cwd=static, timeout=15)
