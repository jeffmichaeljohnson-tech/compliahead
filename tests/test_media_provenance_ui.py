"""Check creator choices through the real Project media form using a local DOM fixture."""
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap.media_provenance import ORIGINAL


class DeclarationUITests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node required")
    def test_original_and_ownership_are_distinct_choices(self):
        static = Path(__file__).resolve().parents[1] / "apps/command_center/static"
        script = r"""
const fs=require("node:fs"), vm=require("node:vm"), assert=require("node:assert/strict");
class Element {
  constructor(tag){ this.tag=tag;this.children=[];this.value=""; }
  append(...values){this.children.push(...values)}
  replaceChildren(...values){this.children=values}
  closest(){return null}
  addEventListener(name,callback){this[name]=callback}
  setAttribute(){}
  removeAttribute(){}
  set innerHTML(value){throw Error("Expected plain text")}
}
const panel=new Element("section"),records=[];
const document={getElementById:id=>id==="project-media"?panel:null,addEventListener(){},dispatchEvent(){}};
document.createElement=tag=>new Element(tag);
const window={CompliAheadCorrections:{history(){}}};
const provider="youtube_studio",account="demo";
const item={path:"sample.wav",status:"review",reasons:["unresolved"],metadata:{status:"none",credit:"",license:"",rights:""},revision:"v1"};
const fetch=async(url,opt)=>{
  const body=opt.body && JSON.parse(opt.body);
  let data={accounts:[{provider,account,label:"Channel"}],selected:[provider,account],items:[item]};
  if(url==="/api/bootstrap-meta")data={csrf_token:"fixture"};
  if(body?.action==="record"){records.push(body);data={recorded:true}}
  return {ok:true,json:async()=>data};
};
function Option(text,value){this.text=text;this.value=value}
vm.runInNewContext(fs.readFileSync("media_library.js","utf8"),
    {document,window,fetch,Option,clearTimeout,Event:class {}});
const tick=()=>new Promise(resolve=>setImmediate(resolve));
function form(){
  const all=[];
  function visit(n){if(!n?.tag)return;all.push(n);n.children.forEach(visit)}
  visit(panel);
  return [all.find(n=>n.tag==="form"),all.filter(n=>n.tag==="select").at(-1),
          all.filter(n=>n.tag==="input").at(-1)];
}
(async()=>{
  await tick();
  let [f,status,ref]=form();
  const option=status.children.find(o=>o.value==="original");
  assert.equal(option.text,process.argv[1]);
  assert.equal(status.value,"");
  status.value="original";status.change();
  assert.ok(ref.disabled); assert.equal(records.length,0);
  f.submit({preventDefault(){}});
  await tick();
  assert.deepEqual(records[0],{action:"record",provider,account,revision:"v1",
     status:"ownership_declared",reference:option.text,attribution:""});
  [f,status,ref]=form();
  status.value="ownership_declared";status.change();
  assert.equal(ref.disabled,false);
  ref.value=option.text;
  f.submit({preventDefault(){}});await tick();
  assert.equal(records.length,1);
  ref.value="";f.submit({preventDefault(){}});await tick();
  assert.equal(records[1].reference,"");
})().catch(e=>{console.error(e);process.exitCode=1});
"""
        subprocess.run(["node", "-e", script, ORIGINAL], cwd=static, check=True, timeout=20)
