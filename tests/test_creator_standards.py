"""Local preferences, strict delivery checks and constrained exceptions."""
from dataclasses import replace
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap import creator_standards as standards
from bootstrap.release_decision import Rule, assess
from tests import test_connected_release as sample


class StandardTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def choose(self, level, **fields):
        view = standards.snapshot(self.root)
        return standards.update(self.root, dict(action="set_standard", revision=view["revision"],
                                                level=level, **fields))

    def test_optional_standard_and_personal_line(self):
        self.assertEqual(standards.draft_check(self.root,"")["hints"], [standards.RULE])
        self.assertEqual(self.choose("flexible")["level"],"flexible")
        self.assertFalse(standards.draft_check(self.root,"")["hints"])
        result = self.choose("strict", line="Sample credit")
        self.assertTrue(result["has_line"])
        self.assertNotIn("Sample credit", (self.root/".nomos42_data/creator/standard.json").read_text())
        for text in ("", "Missing Sample credit", "sample credit"):
            self.assertEqual(standards.draft_check(self.root,text)["reasons"], [standards.RULE])
        self.assertFalse(standards.draft_check(self.root,"Description\nSample credit")["reasons"])
        self.choose("balanced")
        self.assertEqual(standards.draft_check(self.root,"Description")["hints"], [standards.RULE])
        self.assertFalse(self.choose("balanced",line="")["has_line"])

    def test_stale_or_incomplete_update_and_corrupt_choice(self):
        before = standards.snapshot(self.root)
        self.choose("strict")
        with self.assertRaises(ValueError):
            standards.update(self.root, dict(action="set_standard",revision=before["revision"],level="flexible"))
        for bad in (dict(actor="admin"), dict(line="one\ntwo"), dict(line=False), dict(line="a"*241)):
            with self.assertRaises(ValueError):
                self.choose("flexible", **bad)
        file = self.root / ".nomos42_data/creator/standard.json"
        file.write_text("{}")
        with self.assertRaises(ValueError):
            standards.draft_check(self.root,"x")
        if os.name == "nt":
            file.unlink()
            file.write_text("{}")  # Inherited access instead of a protected file.
        else:
            file.chmod(0o644)
        with self.assertRaises(PermissionError):
            self.choose("balanced")


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        p = self.sample = sample.ConnectedTests()
        self.addCleanup(p.doCleanups)
        p.setUp()
        self.addCleanup(p.sender.assert_not_called)
        self.root = p.root
        self.host = Mock(actor="creator",project="sample")
        self.host.pending.side_effect = lambda root:p.connected.prepare(p.source)
        self.host.accept.return_value = True
        self.set_level("strict")

    def set_level(self, level):
        state = standards.snapshot(self.root)
        standards.update(self.root, dict(action="set_standard", revision=state["revision"], level=level))

    def test_explicit_individual_duration_and_wrong_context(self):
        p = self.sample
        held = p.connected.prepare(p.source)
        self.assertEqual(held.decision.reasons, (standards.RULE,))
        view = standards.snapshot(self.root,self.host)
        change = dict(action="personal_exception", revision=view["exception"]["revision"],minutes=2)
        for minutes in (True, 0, 99999, "1", None):
            with self.assertRaises(ValueError):
                standards.update(self.root,dict(change,minutes=minutes),self.host)
        self.host.actor = "other"
        with self.assertRaises(ValueError):
            standards.update(self.root,change,self.host)
        self.host.actor = "creator"
        self.host.accept.assert_not_called()
        standards.update(self.root,change,self.host)
        _, grant = self.host.accept.call_args.args
        self.assertLessEqual(abs(grant.expires-int(time.time())-120),5)
        self.assertEqual(p.connected.prepare(p.source, grant).decision.status,"eligible")
        self.assertEqual(assess(held.release,held.review,grant.expires,grant).status,"held")
        self.set_level("balanced")
        self.set_level("strict")
        self.assertEqual(p.connected.prepare(p.source, grant).decision.status,"held")

    def test_organization_and_missing_rules_cannot_be_overridden(self):
        p = self.sample
        for rules in ((), (Rule("ORG", "organization",False),), (Rule("T", "required",None),)):
            p.connected.policy = lambda release: replace(p.policy(release),rules=rules)
            self.assertEqual(p.connected.prepare(p.source).decision.status,"held")
            self.assertIsNone(standards.snapshot(self.root,self.host)["exception"])
        p.connected.policy = lambda release: replace(p.policy(release),role="team_publisher")
        self.assertIsNone(standards.snapshot(self.root,self.host)["exception"])
        self.set_level("flexible")
        p.connected.policy = lambda release: replace(p.policy(release),rules=(Rule("ORG","organization",False),))
        self.assertEqual(p.connected.prepare(p.source).decision.reasons,("ORG",))

    def test_new_standard_blocks_existing_decision(self):
        p = self.sample
        self.set_level("flexible")
        before = p.connected.prepare(p.source)
        self.assertEqual(before.decision.status,"eligible")
        self.set_level("strict")
        self.assertEqual(p.connected.dispatch(before,p.source,p.sender).status,"held")
