"""Local review actions from synthetic copies, without provider requests."""
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot.os_service import persist_autopilot_state
from bootstrap import policy_obligations as policies, policy_review as review
from bootstrap.creator_connections import ROUTES
from bootstrap.jurisdiction_rules import DEFAULT_FACTS
from bootstrap.policy_sources import ConnectorCopy


class ObligationTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.video = "youtube_studio"

    def configure(self, **facts):
        persist_autopilot_state(self.root, {"watch_scope": "all_files"})
        return review.update(self.root, dict(action="save", states=[], revision=None, facts=DEFAULT_FACTS | facts))

    def acknowledge(self, view):
        return review.update(self.root, dict(action="acknowledge", review_id=view["review_id"]))

    def test_viewing_unconfigured_project_creates_no_files(self):
        self.assertEqual(policies.snapshot(self.root)["status"], "no_folders")
        self.assertEqual(policies.recheck(self.root, "website"), ("CHECK_POLICY_SCOPE",))
        self.assertFalse(list(self.root.iterdir()))

    def test_scoped_holds_deduplicated_without_text_or_paths(self):
        for name in ["private1", "private2"]:
            folder = self.root / name / "policies/platforms/youtube_studio"
            folder.mkdir(parents=True)
            (folder / "terms.md").write_text("Sensitive example. Attribution attribution for commercial use.")
        first = self.configure()
        info = policies.snapshot(self.root)
        self.assertEqual(info["holds"], {self.video:["CHECK_POLICY_VERSION"]})
        row, = info["rows"]
        self.assertEqual(row["count"], 2)
        self.assertEqual(len(row["actions"]), 2)
        self.assertNotIn("private1", str(info))
        self.assertNotIn("Sensitive example", str(info))
        self.assertTrue(policies.recheck(self.root, self.video))
        self.assertFalse(policies.recheck(self.root, "website"))
        final = self.acknowledge(first)
        self.assertFalse(policies.recheck(self.root, self.video))
        (folder / "terms.md").unlink()
        self.assertEqual(policies.snapshot(self.root)["summary"]["pending"], 0)
        self.assertTrue(policies.recheck(self.root, self.video))
        review.update(self.root, dict(action="scan", revision=final["revision"]))
        self.assertEqual(policies.snapshot(self.root)["rows"][0]["event"], "removed")

    def test_unidentified_provider_does_not_narrow_holds(self):
        folder = self.root / "policies/platforms/unrecognized-example"
        folder.mkdir(parents=True)
        (folder / "privacy.md").write_text("Sample privacy notice. Information we collect.")
        self.configure()
        result = policies.snapshot(self.root)
        self.assertEqual(result["holds"].keys(), ROUTES.keys())
        self.assertNotIn(folder.name, str(result))
        self.assertTrue(policies.recheck(self.root, self.video))
        self.assertTrue(policies.recheck(self.root, "website"))

    def test_connector_copy_ages_out_without_rescan(self):
        self.configure()
        end = int(time.time())+300
        delivery = ConnectorCopy(self.root, "terms", self.video, 1, end, True)
        sample = b"<script>commercial use</script>Only a synthetic attribution example."
        new = review.receive_connector_copy(self.root, delivery, sample)
        actions = policies.snapshot(self.root)["rows"][0]["actions"]
        self.assertEqual(len(actions), 1)
        self.assertIn("credit", actions[0])
        self.acknowledge(new)
        before = policies.snapshot(self.root)
        self.assertFalse(before["holds"])
        with patch("bootstrap.policy_sources.time.time",return_value=end):
            after = policies.snapshot(self.root)
            self.assertNotEqual(before["revision"],after["revision"])
            self.assertEqual(after["holds"],{self.video:["CHECK_SOURCE_UNAVAILABLE"]})
            self.assertTrue(policies.recheck(self.root,self.video))
            self.assertFalse(policies.recheck(self.root,"website"))

    def test_project_change_and_damaged_snapshot(self):
        (self.root / "privacy.md").write_text("Effective date. Test privacy notice.")
        self.configure()
        self.assertEqual(policies.snapshot(self.root)["holds"].keys(), ROUTES.keys())
        (self.root / ".nomos42_data/policy-review/state.json").write_text("{}")
        self.assertEqual(policies.snapshot(self.root)["status"],"unavailable")
        self.assertEqual(policies.recheck(self.root, self.video),("CHECK_POLICY_UNAVAILABLE",))

    def test_recheck_uses_existing_host_checks(self):
        self.configure(endorsement=True, youtube_paid_promotion=True)
        self.assertEqual(policies.recheck(self.root,self.video),("ENDORSEMENT_PLACEMENT","YOUTUBE_PAID_PROMOTION"))
        self.assertEqual(policies.recheck(self.root,"website"),("ENDORSEMENT_PLACEMENT",))
        self.assertEqual(policies.recheck(self.root,"other"),("REFERENCE_ONLY",))

    def test_shrunk_scope_hides_source_and_keeps_hold(self):
        (self.root / "included").mkdir()
        (self.root / "scratch.txt").write_text("Test terms mentioning attribution.")
        view = self.configure()
        linked = review.update(self.root, dict(action="link", kind="terms", target=self.video, authorized=True,
                                                path="scratch.txt", revision=view["revision"]))
        persist_autopilot_state(self.root, dict(watch_scope="workspace_only",
                                              onboarding_profile=dict(selected_folders=["included"])))
        self.assertEqual(policies.snapshot(self.root)["status"], "not_checked")
        self.assertEqual(policies.recheck(self.root,self.video), ("CHECK_POLICY_SCOPE",))
        with patch("bootstrap.policy_sources._read", side_effect=AssertionError("Unselected file")):
            review.update(self.root, dict(action="scan", revision=linked["revision"]))
            info = policies.snapshot(self.root)
            self.assertEqual(info["holds"][self.video], ["CHECK_SOURCE_UNAVAILABLE"])
            self.assertNotIn("credit", str(info))
            self.assertNotIn("scratch", str(info))

    def test_local_panels_offer_scoped_next_steps(self):
        import json
        import shutil
        import subprocess
        from bootstrap import jurisdiction_coverage
        if not shutil.which("node"):
            self.skipTest("Node required")
        folder = self.root / "policies/platforms/youtube_studio"
        folder.mkdir(parents=True)
        (folder / "terms.md").write_text("Only local. Check attribution and redistribution.")
        self.configure(texas_notice=True)
        data = dict(obligations=policies.snapshot(self.root),
                    jurisdictions=jurisdiction_coverage.snapshot(self.root))
        script = """
const vm=require("node:vm"),fs=require("node:fs"),assert=require("node:assert/strict");
const window={},data=JSON.parse(fs.readFileSync(0,"utf8")),opened=[];
for(const file of ["policy_obligations.js","jurisdiction_coverage.js"])
  vm.runInNewContext(fs.readFileSync(file,"utf8"),{window});
const el=(tag,text)=>({tag,text,children:[],append(...nodes){this.children.push(...nodes)}});
const button=(text,click)=>({...el("button",text),click});
const options={el,button,open:id=>opened.push(id)};
const flatten=node=>[node,...node.children.flatMap(flatten)];
for (const name of Object.keys(data)) {
  const panel=el("section");
  window.CompliAheadCreator[name](panel,data[name],options);
  const all=flatten(panel);
  const text=all.map(n=>n.text).join(" ");
  assert.doesNotMatch(text,/Only local|terms.md/);
  if (name==="obligations") {
    assert.match(text,/YouTube/);assert.match(text,/credit/);
    assert.match(text,/redistribution/);
  } else {
    assert.match(text,/Texas/);
    assert.match(text,/Open question/);
    assert.match(text,/Release check/);
    const citations=all.filter(n=>n.tag==="a");
    assert.ok(citations.length>=2);
    assert.ok(citations.every(a=>a.href.startsWith("https://")&&a.rel==="noopener noreferrer"));
  }
  all.find(n=>n.tag==="button").click();
}
assert.deepEqual(opened,["policy-review","policy-review"]);
"""
        static = Path(__file__).resolve().parents[1] / "apps/command_center/static"
        subprocess.run(["node", "-e", script], cwd=static, input=json.dumps(data), text=True,
                       check=True, timeout=15)
