"""Local preview receipts contain only bounded observations, never creative material."""
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap import audit_packet
from tests.test_launch_coordinator import CoordinatedProject


class PacketTests(CoordinatedProject, unittest.TestCase):
    def test_text_only_draft_is_identifiable_without_its_content(self):
        revisions = []
        for words in ("Opening day", "Opening week"):
            request = self.request("audit", files=[], text_only=True, accounts=[self.video],
                                   software=[], draft=words)
            code, _, raw = self.send(request)
            self.assertEqual(code, 200)
            self.assertNotIn(words.encode(), raw)
            with ZipFile(BytesIO(raw)) as packet:
                row, = json.loads(packet.read("review.json"))["outputs"]
                self.assertEqual(row["draft"]["assets"], [])
                self.assertRegex(row["draft"]["revision"], "^[a-f0-9]{64}$")
                revisions.append(row["draft"]["revision"])
        self.assertNotEqual(*revisions)

    def test_redacted_rows_and_checksums(self):
        request = self.request("audit")
        code, headers, body = self.send(request)
        self.assertEqual(code,200)
        self.assertIn("launch-audit.zip",headers["Content-Disposition"])
        self.assertEqual(headers["Cache-Control"],"no-store")
        with ZipFile(BytesIO(body)) as packet:
            self.assertEqual(set(packet.namelist()), {"review.json","README.txt","SHA256SUMS"})
            for line in packet.read("SHA256SUMS").decode().splitlines():
                digest, name = line.split("  ")
                self.assertEqual(sha256(packet.read(name)).hexdigest(), digest)
            report = json.loads(packet.read("review.json"))
            self.assertEqual(report["review_sha256"],request["coordinate"]["revision"])
            self.assertTrue(report["preview_only"])
            self.assertFalse(report["publishing_authorized"])
            self.assertFalse(report["published"])
            video, website, software = report["outputs"]
            self.assertFalse(video["local_checks_passed"])
            self.assertEqual(video["draft"]["assets"][0]["content_sha256"],self.asset.digest)
            self.assertEqual(video["draft"]["credits"],1)
            self.assertNotIn("draft", website)
            self.assertTrue(software["local_checks_passed"])
        for value in (self.video,self.web,self.site[1],str(self.root),self.evidence.attribution,
                      self.evidence.reference,self.selection["draft"],self.asset.name,self.project.channel[1]):
            self.assertNotIn(value.encode(),body)
        self.assertNotIn(self.asset.data,body)

    def test_actor_and_changed_record_invalidate_review(self):
        request = self.request("audit")
        self.assertEqual(self.send(request,False)[0],403)
        self.assertEqual(self.send(dict(request,coordinate=dict(request["coordinate"],outputs=[])))[0],400)
        with patch("bootstrap.launch_review.identity",return_value=("host","one","another")):
            self.assertEqual(self.send(request)[0],400)
        self.library.withdraw(self.evidence)
        self.library.record(replace(self.evidence,reference="New source but same wording"))
        self.assertEqual(self.send(request)[0],400)

    def test_changed_selection_after_audit_creation_requires_refresh(self):
        request = self.request("audit")
        original = audit_packet.archive
        def changed(*args):
            body = original(*args)
            self.connections.select(*self.site,enabled=False)
            return body
        with patch.object(audit_packet,"archive",side_effect=changed) as render:
            self.assertEqual(self.send(request)[0],400)
            render.assert_called_once()

    def test_incomplete_checks_leave_usable_audit_without_drafts(self):
        with patch("bootstrap.launch_review._project",return_value=["CHECK_UNAVAILABLE"]):
            self.assertFalse(self.view()["coordination"]["drafts"])
            code,_,raw = self.send(self.request("audit"))
            self.assertEqual(code,200)
            with ZipFile(BytesIO(raw)) as packet:
                rows = json.loads(packet.read("review.json"))["outputs"]
                self.assertEqual([r["local_checks_passed"] for r in rows],[False,False,True])
                self.assertFalse(any("draft" in r for r in rows))


class StudioControlTests(unittest.TestCase):
    def test_separate_manual_downloads_and_stale_response(self):
        import shutil
        import subprocess
        if not shutil.which("node"):
            self.skipTest("Node required for UI tests")
        static = Path(__file__).resolve().parents[1] / "apps/command_center/static"
        script = r"""
const vm=require("node:vm"),fs=require("node:fs"),assert=require("node:assert/strict");
const window={},document={hidden:false},downloads=[],requests=[],prepared=[];
window.CompliAheadPilot={begin:kind=>{
  const atStart=requests.length;
  return ()=>prepared.push([kind,atStart,downloads.length]);
}};
class Node {
  constructor(tag,text){this.tag=tag;this.textContent=text;this.children=[];this.isConnected=true}
  append(...items){this.children.push(...items)}
  setAttribute(k,v){this[k]=v}
  addEventListener(k,fn){this[k]=fn}
  set innerHTML(v){throw Error("Use plain text")}
  click(){downloads.push(this.download)}
}
const env={document,window,setTimeout:fn=>fn(),URL:{createObjectURL:()=>"mock",revokeObjectURL:()=>{}}};
for(const name of ["audit_packet","launch_coordinator"])
  vm.runInNewContext(fs.readFileSync(name+".js","utf8"),env);
(async()=>{
  const data={rows:[{id:"site",label:"<Site>"},{id:"channel",label:"Channel"}],
              coordination:{revision:"v",hints:[],drafts:[
                {id:"site",kind:"credited",member:"01-website.zip"},
                {id:"channel",kind:"replacement",member:"02-video.zip"}]}};
  let current=true, stale=false;
  const send=async req=>{
    requests.push(req.coordinate);
    const name=req.coordinate.action==="drafts"?"launch-drafts.zip":"launch-audit.zip";
    return {headers:{get:k=>k==="Content-Type"?"application/zip":'attachment; filename="'+name+'"'},
      blob:async()=>{if(stale)current=false;return {size:1}}};
  };
  const ui=window.CompliAheadCoordinator.render((...args)=>new Node(...args),data,
    {software:[]},send,()=>current,entry=>entry.id!=="site");
  const [drafts,audit]=ui.children.at(-1).children;
  assert.equal(requests.length,0);
  await drafts.click();
  assert.deepEqual(JSON.parse(JSON.stringify(requests[0])),{action:"drafts",revision:"v",outputs:["channel"]});
  await audit.click();
  assert.equal(requests[1].action,"audit");assert.ok(!("outputs" in requests[1]));
  stale=true;
  await drafts.click();
  await audit.click();
  assert.equal(requests.length,3);
  assert.deepEqual(downloads,["launch-drafts.zip","launch-audit.zip"]);
  assert.deepEqual(prepared,[["download",0,1],["download",1,2]]);
})().catch(e=>{console.error(e);process.exitCode=1;});
"""
        subprocess.run(["node","-e",script], cwd=static, timeout=12, check=True)
