"""Synthetic, consented host snapshots and atomic local destination selection."""
from dataclasses import replace
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap import platform_coverage as coverage
from bootstrap.creator_connections import Access, CreatorConnections, ROUTES


class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.now = int(time.time())
        self.video = Access("youtube_studio","music","sample","creator","first",self.now+300)
        self.site = replace(self.video,provider="website",account="https://shop.example")
        self.host = Mock(return_value=(self.video,self.site),local_only=True,monitor_host_id="local",
                         monitor_actor="creator",monitor_project="sample")
        self.registry = CreatorConnections(self.root,self.host)
        self.transport = self.enterContext(patch("http.client.HTTPSConnection",side_effect=AssertionError))
        self.addCleanup(self.transport.assert_not_called)

    def request(self):
        result = coverage.snapshot(self.registry)
        return dict(action="add_destinations",revision=result["revision"],
                    choices=[r["choice"] for r in result["candidates"]])

    def test_routes_and_local_readers(self):
        result = coverage.snapshot(self.registry)
        self.assertEqual({r["id"]:r["route"] for r in result["coverage"]},ROUTES)
        self.assertEqual(result["source"],"local")
        self.assertEqual(len(result["candidates"]),2)
        self.assertEqual(self.registry.selections(),{})
        original = self.request()
        self.assertEqual(coverage.add(self.registry,original),dict(added=2))
        self.assertFalse(coverage.snapshot(self.registry)["candidates"])
        with self.assertRaises(ValueError):
            coverage.add(self.registry,original)
        self.assertEqual(len(self.registry.selections()),2)
        self.host.reset_mock()
        summary = coverage.agent_capabilities(self.root)
        self.host.assert_not_called()
        self.assertEqual(summary["saved_by_route"],dict(video=1,website=1,reference=0))
        self.assertFalse(summary["publication_authorized"])
        for value in ("music", "shop.example", "first", "creator"):
            self.assertNotIn(value,json.dumps(summary))

    def test_one_selection_and_no_implicit_reconnect(self):
        payload = self.request()
        payload["choices"] = payload["choices"][:1]
        self.assertEqual(coverage.add(self.registry,payload),{"added":1})
        key, = self.registry.selections()
        self.registry.select(*key,enabled=False)
        self.assertEqual(len(coverage.snapshot(self.registry)["candidates"]),2)
        self.assertFalse(self.registry.selections())

    def test_no_partial_saves_on_stale_or_malformed_reports(self):
        payload = self.request()
        for revised in ((self.site,), (self.video,self.video), (self.site, replace(self.video,actor="other")),
                        (self.video,replace(self.site,permission="revoked")),
                        (self.video,replace(self.site,expires=self.now-1)),
                        (self.video,replace(self.site,revision="new"))):
            self.host.return_value = revised
            with self.assertRaises(ValueError):
                coverage.add(self.registry,payload)
            self.assertEqual(self.registry.selections(),{})
        self.host.return_value = (self.video,self.site)
        for altered in (dict(choices=[]),dict(choices=["a"*64]),dict(account="unknown"),
                        dict(choices=payload["choices"]*2),dict(revision="f"*64)):
            with self.assertRaises(ValueError):
                coverage.add(self.registry,payload | altered)
            self.assertEqual(self.registry.selections(),{})

    def test_disconnected_nonlocal_and_simulated(self):
        self.host.local_only = False
        self.assertFalse(coverage.snapshot(self.registry)["candidates"])
        self.host.assert_not_called()
        self.host.local_only = True
        self.host.simulated = True
        self.assertEqual(coverage.snapshot(self.registry)["source"],"simulated")
        self.host.side_effect = OSError("private account name")
        report = coverage.snapshot(self.registry)
        self.assertEqual(report["source"],"unavailable")
        self.assertNotIn("private",json.dumps(report))
        self.assertFalse(report["candidates"])
