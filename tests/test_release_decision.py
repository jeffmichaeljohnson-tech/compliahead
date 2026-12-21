"""Synthetic website and video release checks with loopback-only delivery."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bootstrap.release_decision import Decision, DestinationGrant, PersonalException, Release, Review, Rule, assess, dispatch
from bootstrap.release_assets import Asset, AssetOption, EvidenceStatus, RightsEvidence, prepare_release
from readiness.launch_fixture import projects
from readiness.launch_recorder import Operation, Receiver, Counts, assert_ready, check, listen, observe, transfer


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.now = int(time.time())
        self.action = Release("sample", "launch", "website", "sample-site", "general",
                              "public", "First edition", "now", b"ABCD")
        self.review = Review("creator", "solo_owner", "rev-A", self.action.fingerprint(),
                             self.now + 600, (Rule("permission", "required", True),))
        self.expected = assess(self.action, self.review, self.now)
        self.assertEqual(self.expected.status, "eligible")

    def test_each_changed_field_invalidates_the_decision_even_with_fresh_checks(self):
        send = Mock(return_value=True)
        for field, value in dict(project="other", operation="other", route="video", account="second",
                description="Second edition", content=b"ABCE", audience="limited",
                visibility="private", schedule="later").items():
            with self.subTest(field=field):
                action = replace(self.action, **{field: value})
                review = replace(self.review, release_digest=action.fingerprint())
                result = dispatch(self.directory, self.expected, lambda: (action, review), send)
                self.assertEqual(result.status, "held")
        for change in (dict(role="viewer"), dict(role="team_publisher"), dict(actor="second"),
                       dict(valid_until=self.now), dict(valid_from=self.now + 1000),
                       dict(policy_revision="rev-B"), dict(rules=())):
            review = replace(self.review, **change)
            result = dispatch(self.directory, self.expected, lambda: (self.action, review), send)
            self.assertEqual(result.status, "held")
        self.assertEqual(dispatch(self.directory, self.expected, Mock(side_effect=TimeoutError), send).status, "held")
        send.assert_not_called()
        self.assertEqual(dispatch(self.directory, self.expected, lambda: (self.action, self.review), send).status, "accepted")
        send.assert_called_once_with(self.action.envelope())

    def test_connected_releases_require_current_destination_permissions(self):
        action = replace(self.action, destination="website")
        review = replace(self.review, release_digest=action.fingerprint())
        grant = DestinationGrant("website", action.project, review.actor, action.route, action.account,
                                 action.audience, action.visibility, "publish", "initial", self.now + 90)
        approved = replace(review, grant=grant)
        before = assess(action, approved, self.now)
        self.assertEqual((before.status, before.valid_until), ("eligible", grant.expires))
        self.assertEqual(assess(action, approved, grant.expires).status, "held")
        sender = Mock(return_value=True)
        for stale in (None, replace(grant, revision="new"), replace(grant, expires=self.now),
                      replace(grant, permission="read"), replace(grant, actor="someone-else"),
                      replace(grant, route="video"), replace(grant, project="other"),
                      replace(grant, destination="shopify_app"), replace(grant, account="other"),
                      replace(grant, visibility="private"), replace(grant, audience="members")):
            with self.subTest(grant=stale):
                result = dispatch(self.directory, before, lambda: (action, replace(review, grant=stale)), sender)
                self.assertEqual(result.status, "held")
        sender.assert_not_called()
        for account in (action.account, "second-site"):
            selected = replace(action, account=account)
            current = replace(approved, release_digest=selected.fingerprint(), grant=replace(grant, account=account))
            preview = assess(selected, current, self.now)
            for status in ("accepted", "held"):
                result = dispatch(self.directory, preview, lambda: (selected, current), sender)
                self.assertEqual(result.status, status)
        self.assertEqual(sender.call_count, 2)

    def test_incomplete_or_unknown_cannot_authorize(self):
        for field in ("account", "audience", "schedule", "visibility", "operation", "project"):
            self.assertEqual(assess(replace(self.action, **{field:""}), self.review, self.now).status, "held")
        for state in (None, 1, "yes", False):
            rule = Rule("permission", "required", state)
            result = assess(self.action, replace(self.review, rules=(rule,)), self.now)
            self.assertEqual(result.status, "held")
        send = Mock()
        self.assertEqual(dispatch(self.directory, Decision("preview"), Mock(), send).status, "held")
        for snapshot in (self.expected, Decision("held"), Decision("accepted")):
            self.assertEqual(dispatch(self.directory, self.expected, lambda: snapshot, send).status, "held")
        send.assert_not_called()

    def test_envelope_change_after_assessment_does_not_reserve(self):
        send = Mock(return_value=True)
        body = self.action.envelope()
        with patch.object(Release, "envelope", side_effect=[body, body + b"changed"]):
            outcome = dispatch(self.directory, self.expected, lambda: (self.action, self.review), send)
        self.assertEqual(outcome.reasons, ("SELECTION_CHANGED",))
        send.assert_not_called()
        self.assertEqual(dispatch(self.directory, self.expected, lambda: (self.action, self.review), send).status,
                         "accepted")

    def test_personal_exception_cannot_clear_team_or_required_rules(self):
        exception = PersonalException("creator", "rev-A", self.action.fingerprint(), "quality", self.now + 60)
        review = replace(self.review, rules=(Rule("quality", "personal", False),))
        decision = assess(self.action, review, self.now, exception)
        self.assertEqual(decision.status, "eligible")
        self.assertEqual(decision.valid_until, exception.expires)
        for owner in ("organization", "platform", "required"):
            rules = (Rule("quality", owner, False),)
            self.assertEqual(assess(self.action, replace(review, rules=rules), self.now, exception).status, "held")
        for change in (dict(actor="other"), dict(role="team_publisher"), dict(policy_revision="rev-B"),
                       dict(rules=(Rule("quality", "personal", None),))):
            self.assertEqual(assess(self.action, replace(review, **change), self.now, exception).status, "held")
        self.assertEqual(assess(self.action, review, exception.expires, exception).status, "held")
        with patch("bootstrap.release_decision.time.time", return_value=exception.expires):
            send = Mock()
            self.assertEqual(dispatch(self.directory, decision, lambda: (self.action, review), send, exception).status, "held")
            send.assert_not_called()

    def test_two_senders_and_uncertain_delivery_never_resend(self):
        send = Mock(side_effect=TimeoutError)
        def deliver():
            return dispatch(self.directory, self.expected, lambda: (self.action, self.review), send).status
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(list(pool.map(lambda _: deliver(), range(2))), ["uncertain", "held"])
        self.assertEqual(deliver(), "held")
        send.assert_called_once()
        self.assertEqual(next(self.directory.iterdir()).read_text().strip(), self.expected.digest)

    def test_website_and_video_have_independent_delivery_and_observation(self):
        with projects() as (launch, root, _):
            original = AssetOption(Asset("original.au", b"fixture-only"),
                                   RightsEvidence(EvidenceStatus.UNRESOLVED, "review"))
            sound = launch.replacement_audio
            alternate = AssetOption(Asset(sound.filename, sound.data), RightsEvidence(
                EvidenceStatus.LICENSED, sound.license_id, frozenset({"video"}), attribution="Fixture sound",
                requires_attribution=True, account=launch.video_account))
            ready = prepare_release(original, "video", (alternate,), account=launch.video_account)
            self.assertTrue(ready.substituted)
            with ZipFile(BytesIO(ready.data)) as bundle:
                self.assertEqual(bundle.read("ATTRIBUTION.txt"), b"Fixture sound")
                self.assertEqual(bundle.read(sound.filename), sound.data)
            for name, website_ok, video_ok in (("before", True, True), ("website_only", True, False),
                                               ("video_only", False, True), ("after", True, True)):
                for route, account, data, allowed in (
                    ("website", launch.website_account, (root / "index.html").read_bytes(), website_ok),
                    ("video", launch.video_account, ready.data, video_ok),
                ):
                    with self.subTest(operation=name, route=route):
                        action = replace(self.action, project=launch.primary.id, operation=name, route=route,
                                         account=account, content=data)
                        digest = sha256(action.envelope()).hexdigest()
                        review = replace(self.review, release_digest=digest)
                        before = assess(action, review, self.now)
                        current = replace(review, rules=(Rule("destination_permission", "platform", allowed),))
                        op = Operation(launch.run_id, name, route, digest)
                        with observe(self.directory / (name + route), op) as streams:
                            with listen(Receiver(*streams[1:])) as port:
                                sender = streams[0]
                                assert_ready(sender, port)
                                result = dispatch(self.directory / "attempts", before, lambda: (action, current),
                                                  lambda body: transfer(sender, port, body) == 201)
                                self.assertEqual(result.status, "accepted" if allowed else "held")
                                if result.status == "held":
                                    sender.mark("held")
                                assert_ready(sender, port)
                            for stream in streams:
                                stream.mark("close")
                            n = int(allowed)
                            check(op, Counts(n, n, n, n), *streams)
