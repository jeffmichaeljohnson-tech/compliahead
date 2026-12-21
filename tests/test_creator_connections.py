"""Synthetic host identities only."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap.creator_connections import Access, CreatorConnections, catalog, identifier, youtube_channels
from bootstrap.release_decision import Release
from platforms import SUPPORTED_AGENT_ECOSYSTEMS, SUPPORTED_MARKETPLACES, SUPPORTED_PARTNER_OEMS


class ConnectionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.key = ("youtube_studio", "sample-channel")
        self.account = Access(*self.key, "project", "creator", "rev-1", int(time.time()) + 300, "publish",
                              frozenset({"general"}), frozenset({"public"}))
        self.action = Release("project", "op", "video", self.key[1], "general", "public",
                              "", "now", b"clip", self.key[0])
        self.source = Mock(return_value=[self.account])
        self.local = CreatorConnections(self.root, self.source)

    def test_catalog_manual_entry_and_no_implicit_contact(self):
        available = {item["id"] for item in catalog()}
        self.assertTrue(set(SUPPORTED_AGENT_ECOSYSTEMS + SUPPORTED_MARKETPLACES +
                            SUPPORTED_PARTNER_OEMS) <= available)
        registry = CreatorConnections(self.root)
        self.assertFalse(registry.snapshot()["accounts"])
        self.assertFalse(registry.path.parent.exists())
        registry.select("website", "https://Launch.Example/", enabled=True)
        registry.select("website", "launch.example", enabled=True)
        self.assertEqual(list(registry.selections()), [("website", "https://launch.example")])
        self.assertEqual(registry.snapshot()["discovery"], "local_only")
        self.assertEqual(registry.snapshot()["accounts"][0]["status"], "saved")
        for account in ("http://site.example", "https://site.example/a", "a.example?x",
                        "site.example#fragment", "one@site.example", "127.0.0.1", "example..com", "x:5000"):
            with self.assertRaises(ValueError):
                identifier("website", account)
        for account in ("", "one/two", "https://x.example", "x?y=z", "a b"):
            with self.assertRaises(ValueError):
                identifier(self.key[0], account)

    def test_grant_is_exact_and_revocation_is_immediate(self):
        self.assertEqual(self.local.snapshot()["accounts"][0]["status"], "discovered")
        self.assertIsNone(self.local.grant(self.action, "creator"))
        self.local.select(*self.key, enabled=True)
        first = self.local.grant(self.action, "creator")
        self.assertTrue(first.permits(self.action, "creator", int(time.time())))
        self.assertIsNone(self.local.grant(self.action, "other"))
        for change in (dict(project="other"), dict(account="other"), dict(destination="tiktok_direct_post"),
                       dict(visibility="private"), dict(audience="members"), dict(route="website")):
            self.assertIsNone(self.local.grant(replace(self.action, **change), "creator"))
        for change in (dict(expires=0), dict(permission="read"), dict(project="other")):
            self.source.return_value = [replace(self.account, **change)]
            self.assertIsNone(self.local.grant(self.action, "creator"))
        self.source.return_value = [self.account]
        self.local.select(*self.key, enabled=False)
        self.assertIsNone(self.local.grant(self.action, "creator"))
        self.local.select(*self.key, enabled=True)
        self.assertNotEqual(first.revision, self.local.grant(self.action, "creator").revision)
        self.assertNotIn(self.account.actor, self.local.path.read_text())
        self.assertNotIn(self.account.revision, self.local.path.read_text())

    def test_failed_or_ambiguous_discovery_does_not_reuse_access(self):
        self.local.select(*self.key, enabled=True)
        expired = replace(self.account, expires=0)
        for values in ([self.account, self.account], [None], [expired, self.account], [self.account, expired]):
            self.source.return_value = values
            self.assertEqual(self.local.snapshot()["discovery"], "unavailable")
            with self.assertRaises(ValueError):
                self.local.grant(self.action, "creator")
        self.source.side_effect = TimeoutError
        self.assertEqual(self.local.snapshot()["accounts"][0]["status"], "saved")
        with self.assertRaises(TimeoutError):
            self.local.grant(self.action, "creator")

    def test_discovery_uses_only_authorized_channel_ids_and_cannot_publish(self):
        req = Mock()
        req.return_value.execute.side_effect = [
            {"items": [{"id": "sample-channel"}], "nextPageToken": "more"},
            {"items": [{"id": "second"}]},
        ]
        accounts = youtube_channels(req, project="project", actor="creator", revision="v2", expires=self.account.expires)
        self.assertEqual([a.account for a in accounts], ["sample-channel", "second"])
        self.assertTrue(all(a.permission == "read" for a in accounts))
        self.assertEqual(req.call_args_list[0].kwargs, dict(part="id", mine=True, maxResults=50,
                                                           fields="items(id),nextPageToken"))
        self.assertEqual(req.call_args.kwargs["pageToken"], "more")
        self.local.select(*self.key, enabled=True)
        self.source.return_value = accounts
        self.assertIsNone(self.local.grant(self.action, "creator"))
        with self.assertRaises(PermissionError):
            youtube_channels(req, project="project", actor="creator", revision="v2", expires=0)
        self.assertEqual(req.call_count, 2)

    def test_concurrent_adds_restart_and_damaged_state(self):
        def add(number):
            CreatorConnections(self.root).select("website", f"sample{number}.example", enabled=True)
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(add, range(12)))
        self.assertEqual(len(self.local.selections()), 12)
        self.local.path.write_text("invalid")
        with self.assertRaises(ValueError):
            self.local.select(*self.key, enabled=True)
        self.assertEqual(self.local.path.read_text(), "invalid")
