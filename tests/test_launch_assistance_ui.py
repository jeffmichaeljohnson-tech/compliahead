"""The launch summary uses text nodes. Restoring an alternative needs a new review."""
from pathlib import Path
import shutil
import subprocess
import unittest


class AssistanceUITests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node required for Studio UI tests")
    def test_group_and_restore(self):
        script = r"""
const assert = require("node:assert/strict"), vm = require("node:vm"), fs = require("node:fs");
class Node {
  constructor(tag){this.tag=tag; this.children=[]; this.isConnected=true;}
  setAttribute(k,v){this[k]=v;}
  set innerHTML(v){throw Error("Expected plain text");}
  addEventListener(k,f){this[k]=f;}
  append(...els){this.children.push(...els);}
  replaceChildren(){this.children=[];}
  focus(){this.focused=true;}
  scrollIntoView(){this.visible=true;}
}
const window={}, media=new Node("section");
const document={createElement:tag=>new Node(tag),getElementById:key=>key==="project-media"?media:null};
vm.runInNewContext(fs.readFileSync("launch_assistance.js","utf8"),{window,document});
const {summary,alternate}=window.CompliAheadAssistance;
const a={id:"one",label:"A",alternative:{original:"a.wav",path:"b.wav",credits:["<Sample>"]}};
const section=summary({rows:[a,{id:"two",label:"B"}],checked:0,assistance:{
  existing:0,corrected:0,alternatives:1,decisions:[{topic:"permissions",outputs:["one","two"]}]}});
assert.equal(section.children.length,3);
const group=section.children[2];
assert.equal(group.children[1].textContent,"A · B");
group.children[2].click();
assert.ok(media.focused && media.visible);
let paused=false,restored=0,downloads=0;
const card=new Node("article");
alternate(card,a,false,value=>{paused=value;if(!value)restored++;return value;},
          ()=>{downloads++;return new Node("download");});
const area=card.children[0], toggle=area.children.at(-1);
assert.equal(area.children[2].textContent,"<Sample>");
assert.equal(area.children[3].tag,"download");
toggle.click();
assert.ok(paused);
assert.equal(area.children.length,2);
assert.equal(toggle.textContent,"Restore alternative");
toggle.click();
assert.equal(restored,1);
assert.equal(downloads,1);
assert.equal(area.children.length,2);
"""
        static = Path(__file__).resolve().parents[1] / "apps/command_center/static"
        result = subprocess.run(["node", "-e", script], cwd=static, capture_output=True, text=True, timeout=12)
        self.assertEqual(result.returncode, 0, result.stderr)
