"""Verify actual assets and interactive destination choices without a network."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from apps.command_center.server import CommandCenterStudio


class ControlsTests(unittest.TestCase):
    def test_all_controls_are_served_once(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        studio = CommandCenterStudio(root)
        page = studio.dispatch_request("GET","/studio")[2]
        for stem in ("creator_standards","processing_modes","platform_coverage","policy_obligations",
                     "jurisdiction_coverage","launch_coordinator","audit_packet","creator_controls"):
            name = stem + (".css" if stem=="creator_controls" else ".js")
            path = "/static/"+name
            self.assertEqual(page.count(path.encode()),1)
            status, _, body = studio.dispatch_request("GET",path)
            self.assertEqual(status,200)
            self.assertEqual(body,(studio.static_dir/name).read_bytes())
        self.assertLess(page.index(b"/static/audit_packet.js"),page.index(b"/static/launch_review.js"))

    @unittest.skipUnless(shutil.which("node"), "Node required")
    def test_platform_fresh_selections_only(self):
        script = """
const vm=require("node:vm"),fs=require("node:fs"),assert=require("node:assert/strict");
const window={}, document={getElementById:()=>null};
vm.runInNewContext(fs.readFileSync("platform_coverage.js","utf8"),{window,document});
const el=(tag,text)=>({tag,text,children:[],append(...nodes){this.children.push(...nodes)},
  addEventListener(name,f){this[name]=f}});
const panel=el("section"),saved=[];
const button=(label,click)=>({...el("button",label),click});
const data={coverage:[{id:"youtube_studio",route:"video",label:"Channel",saved:0,matched:0}],
  source:"local",revision:"current",editors:{},capacity:2,
  candidates:["one","two"].map(choice=>({provider:"youtube_studio",choice,account:"sample"}))};
window.CompliAheadCreator.platforms(panel,data,{el,button,save:body=>saved.push(body)});
const group=panel.children.find(n=>n.tag==="fieldset"), [all,save]=group.children[2].children;
assert.equal(save.disabled,true);
all.click();
assert.equal(save.disabled,false);
assert.equal(saved.length,0);
const first=group.children[1].children[0].children[0];
first.checked=false;first.change();save.click();
assert.deepEqual(JSON.parse(JSON.stringify(saved)),[{action:"add_destinations",revision:"current",choices:["two"]}]);
"""
        subprocess.run(["node","-e",script],timeout=15,cwd=ROOT/"apps/command_center/static",check=True)
