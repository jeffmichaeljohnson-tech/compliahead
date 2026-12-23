"""No external services. Exercise a trusted processor with synthetic status flags."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests.test_processing_modes import Project, Processor
from apps.autopilot import processing_worker as worker
from bootstrap import processing_modes as modes


class WorkerTests(Project, unittest.TestCase):
    def test_signals_only_and_checked_equivalence(self):
        with patch("bootstrap.policy_review.agent_summary", return_value=dict(
                status="REVIEW",changed_sources=3, names=["private.txt"],draft_count=1,
                creator_capabilities={"standard":"strict","saved_by_route":{"video":12}})), \
             patch("apps.autopilot.media_progress.snapshot",return_value=dict(
                state="checked", review=1, corrections=2, path="sample.wav")):
            for mode, groups in (("local",0),("hybrid",1),("cloud",2)):
                state = self.choose(mode)
                view = modes.update(self.root,dict(action="run_processing",revision=state["revision"]),self.host)
                self.assertEqual(view["last"]["tasks"],["review_notices","check_drafts","review_media","view_corrections"])
                if groups:
                    payload, = self.host.sent
                    self.assertEqual(len(payload["batch"]),groups)
                    for text in ("private.txt","sample.wav","creator","strict","Example processor",str(self.root)):
                        self.assertNotIn(text,str(payload))
                else:
                    self.assertFalse(self.host.sent)
                self.host.sent.clear()
                self.assertIsNone(worker.tick(self.root,self.host))
                self.assertFalse(self.host.sent)

    def test_missing_changed_replayed_and_unexpected_results(self):
        self.choose("cloud")
        self.assertEqual(worker.run(self.root,self.host)["status"],"incomplete")
        old = worker.evaluate_batch(self.host.sent[0])
        for reply in (old,{},dict(old, extra="untrusted"),True):
            self.host.compute = lambda grant,request:reply
            self.assertEqual(worker.run(self.root,self.host)["status"],"unavailable")
        self.host.grant = None
        self.assertEqual(worker.run(self.root,self.host)["status"],"unavailable")
        self.assertEqual(len(self.host.sent),1)

    def test_revocation_before_handoff_sends_nothing(self):
        self.choose("hybrid")
        original = worker._observe
        def revoke(root):
            result = original(root)
            self.host.grant = None
            return result
        with patch.object(worker, "_observe", side_effect=revoke):
            with self.assertRaises(ValueError):
                worker.run(self.root, self.host)
        self.assertIsNone(worker.tick(self.root, self.host))
        self.assertFalse(self.host.sent)

    def test_stop_discards_inflight_and_does_not_replay(self):
        state = self.choose("hybrid")
        def delayed(grant, request):
            self.choose("local")
            return Processor.compute(self.host,grant,request)
        self.host.compute = delayed
        with self.assertRaises(ValueError):
            worker.run(self.root,self.host)
        self.assertIsNone(worker.recent(self.root,state["revision"]))
        worker.tick(self.root,self.host)
        self.assertEqual(len(self.host.sent),1)

    def test_no_extras_and_no_suppression(self):
        batch = worker._observe(self.root)
        with self.assertRaises(ValueError):
            worker.evaluate_batch(dict(request="a"*32, batch=[dict(batch[0],name="extra")]))
        self.choose("cloud")
        self.host.compute = lambda grant,request:dict(request=request["request"], results=[])
        self.assertEqual(worker.run(self.root,self.host)["status"],"unavailable")
