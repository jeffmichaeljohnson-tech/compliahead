"""Synthetic channel IDs and mocked provider requests only."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import secrets
import sys
from threading import Event
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap.creator_connections import YouTubeSignIn
from bootstrap.youtube_monitor import NOTICE_REVISION


class YouTubeMonitorTests(unittest.TestCase):
    def setUp(self):
        self.auth = YouTubeSignIn(8430, "sample.apps.googleusercontent.com")
        self.api = self.enterContext(patch("bootstrap.creator_connections._google_json"))
        self.clock = self.enterContext(patch("bootstrap.youtube_monitor.time"))
        self.tick = 100
        self.epoch = 1_700_000_000
        self.clock.monotonic.side_effect = lambda: self.tick
        self.clock.time.side_effect = lambda: self.epoch
        self.token = secrets.token_urlsafe()

    def advance(self, seconds):
        self.tick += seconds
        self.epoch += seconds

    def begin(self, **kwargs):
        url = self.auth.begin(privacy_accepted=True, notice_revision=NOTICE_REVISION, **kwargs)
        return parse_qs(urlsplit(url).query)

    def test_begin_requires_current_agreement_before_changing_session(self):
        self.sign_in()
        self.api.reset_mock()
        session = self.auth.workflow_context()
        for monitor in (False, True):
            for args in ({}, dict(privacy_accepted=True), dict(privacy_accepted=True, notice_revision="old"),
                         *(dict(privacy_accepted=x, notice_revision=NOTICE_REVISION)
                           for x in (False, 1, "true", None))):
                with self.subTest(monitor=monitor, args=args), self.assertRaises(PermissionError):
                    self.auth.begin(monitor=monitor, **args)
                self.assertEqual(self.auth.workflow_context(), session)
        self.assertEqual(self.auth.monitor_status()["status"], "active")
        self.auth.clear()
        with self.assertRaises(PermissionError):
            self.auth.begin()
        self.assertEqual(self.auth.monitor_status()["status"], "off")
        self.api.assert_not_called()

    def sign_in(self, *, monitor=True, lifetime=3600):
        args = self.begin(monitor=monitor)
        if monitor:
            self.assertEqual(self.auth.monitor_status()["status"], "pending")
        self.assertEqual(args["access_type"], ["online"])
        self.api.side_effect = [
            dict(access_token=self.token, token_type="Bearer", scope=args["scope"][0],
                 expires_in=lifetime),
            {"items": [{"id": "first-channel"}]},
        ]
        self.assertTrue(self.auth.finish(self.auth.host, dict(state=args["state"], code=["sample-code"])))
        self.api.side_effect = None

    def test_single_discovery_does_not_enable_refresh(self):
        self.sign_in(monitor=False)
        self.advance(900)
        self.assertEqual(self.auth.refresh_monitor(force=True),
                         dict(status="off", count=0, checked_at=None, expires=None))
        self.assertEqual(self.api.call_count, 2)
        snapshot = dict(accounts=[])
        self.auth.merge(snapshot)
        self.assertEqual([entry["account"] for entry in snapshot["accounts"]], ["first-channel"])
        self.assertIsNone(self.auth._token)

    def test_refresh_cadence_and_channel_ids_only(self):
        self.sign_in()
        expires = self.epoch + 3600
        self.assertEqual(self.auth.monitor_status(),
                         dict(status="active", count=1, checked_at=self.epoch, expires=expires))
        self.api.reset_mock()
        self.api.return_value = {"items": [{"id": "updated-channel", "snippet": "ignored"}]}
        self.advance(29)
        self.auth.refresh_monitor(force=True)
        self.api.assert_not_called()
        self.advance(1)
        status = self.auth.refresh_monitor(force=True)
        self.assertEqual(status, dict(status="active", count=1, checked_at=self.epoch, expires=expires))
        host, path = self.api.call_args.args
        self.assertEqual(host, "youtube.googleapis.com")
        self.assertEqual(urlsplit(path).path, "/youtube/v3/channels")
        self.assertEqual(parse_qs(urlsplit(path).query),
                         dict(part=["id"], mine=["true"], maxResults=["50"], fields=["items(id),nextPageToken"]))
        self.assertEqual(self.api.call_args.kwargs["headers"], {"Authorization": "Bearer " + self.token})
        saved = dict(provider="youtube_studio", account="first-channel", status="saved", saved=True)
        snapshot = dict(accounts=[saved.copy()])
        self.auth.merge(snapshot)
        self.assertEqual(snapshot["accounts"][0], saved)
        self.assertEqual(snapshot["accounts"][1],
                         dict(provider="youtube_studio", account="updated-channel", status="discovered", saved=False))
        self.advance(899)
        self.auth.refresh_monitor()
        self.assertEqual(self.api.call_count, 1)
        self.advance(1)
        self.auth.refresh_monitor()
        self.assertEqual(self.api.call_count, 2)

    def test_pending_expiry_and_provider_failure_can_recover(self):
        args = self.begin(monitor=True)
        self.advance(300)
        self.assertEqual(self.auth.monitor_status()["status"], "unavailable")
        self.assertFalse(self.auth.finish(self.auth.host, dict(state=args["state"], code=["sample-code"])))
        self.api.assert_not_called()
        self.sign_in(lifetime=90)
        self.advance(30)
        self.api.side_effect = TimeoutError("private provider details")
        status = self.auth.refresh_monitor(force=True)
        self.assertEqual(status, dict(status="unavailable", count=0, checked_at=self.epoch,
                                      expires=self.epoch + 60))
        self.auth.refresh_monitor(force=True)
        self.assertEqual(self.api.call_count, 3)
        self.advance(30)
        self.api.side_effect = None
        self.api.return_value = {"items": []}
        self.assertEqual(self.auth.refresh_monitor(force=True)["status"], "active")
        self.advance(30)
        self.assertEqual(self.auth.monitor_status()["status"], "expired")
        self.assertIsNone(self.auth._token)
        self.auth.refresh_monitor(force=True)
        self.assertEqual(self.api.call_count, 4)

    def test_new_opt_in_ignores_prior_inflight_refresh(self):
        self.sign_in()
        self.advance(900)
        started, release = Event(), Event()

        def response(*args, **kwargs):
            started.set()
            if not release.wait(5):
                raise TimeoutError
            return {"items": [{"id": "prior-channel"}], "nextPageToken": "more"}

        self.api.reset_mock(side_effect=True)
        self.api.side_effect = response
        with ThreadPoolExecutor(max_workers=1) as pool:
            running = pool.submit(self.auth.refresh_monitor)
            try:
                self.assertTrue(started.wait(5))
                self.auth.refresh_monitor(force=True)
                self.assertEqual(self.api.call_count, 1)
                self.auth.clear()
                self.assertEqual(self.auth.monitor_status()["status"], "off")
                self.assertIsNone(self.auth._token)
                self.begin(monitor=True)
            finally:
                release.set()
            self.assertEqual(running.result(timeout=5),
                             dict(status="pending", count=0, checked_at=None, expires=None))
        self.assertEqual(self.api.call_count, 1)

    def test_clear_ignores_inflight_sign_in_result(self):
        args = self.begin(monitor=True)

        def token_response(*args, **kwargs):
            self.auth.clear()
            return dict(access_token=self.token, token_type="Bearer", scope=args_scope, expires_in=3600)

        args_scope = args["scope"][0]
        self.api.side_effect = token_response
        self.assertFalse(self.auth.finish(self.auth.host, dict(state=args["state"], code=["sample-code"])))
        self.assertEqual(self.auth.monitor_status()["status"], "off")
        self.assertIsNone(self.auth._token)
        self.assertEqual(self.api.call_count, 1)
