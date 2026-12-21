"""Studio controls run only after loopback, CSRF and payload checks."""
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from apps.command_center.server import CommandCenterStudio
from apps.autopilot.os_service import persist_autopilot_state
from bootstrap.creator_connections import Access
from bootstrap.processing_modes import Permission, scope
from apps.autopilot.processing_worker import evaluate_batch


class CreatorRoutesTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        persist_autopilot_state(self.root,dict(watch_scope="all_files",installed=False,cpu_mode="balanced"))
        self.expiry = int(time.time())+600
        self.access = Access("threads","channel","project","owner","session",self.expiry)
        self.reader = Mock(return_value=(self.access,),local_only=True,monitor_host_id="local",
                           monitor_actor="owner",monitor_project="project")
        self.processor = Mock()
        self.processor.permission.return_value = Permission("Test host","owner","project",scope(self.root),
                                                            "session",self.expiry,("hybrid","cloud"))
        self.processor.compute.side_effect = lambda grant, data:evaluate_batch(data)
        self.studio = CommandCenterStudio(self.root,account_source=self.reader, processing_host=self.processor)
        self.headers = {"Host":"localhost:8430","Origin":"http://localhost:8430",
                        "X-CompliAhead-CSRF":self.studio.csrf_token,"Content-Type":"application/json"}
        network = self.enterContext(patch("http.client.HTTPSConnection",side_effect=AssertionError))
        self.addCleanup(network.assert_not_called)

    def post(self, data, expected=200, **overrides):
        raw = data if isinstance(data,bytes) else json.dumps(data).encode()
        code, headers, body = self.studio.dispatch_request("POST","/api/creator-controls",self.headers | overrides,raw)
        self.assertEqual(code,expected,body[:150])
        if code == 200:
            self.assertEqual(headers["Cache-Control"],"no-store")
        return json.loads(body)

    def test_no_implicit_writes_and_no_partial_host_data(self):
        initial = self.post(dict(action="overview"))
        self.assertEqual(initial["standards"]["level"],"balanced")
        self.assertEqual(initial["processing"]["mode"],"local")
        self.processor.compute.assert_not_called()
        self.assertFalse(self.studio.connections.selections())
        platform = initial["platforms"]
        candidate, = platform["candidates"]
        request = dict(action="add_destinations",revision=platform["revision"],choices=[candidate["choice"]])
        self.assertEqual(self.post(request),dict(added=1))
        self.post(request,409)
        self.reader.side_effect = ValueError("private marker")
        refresh = self.post(dict(action="overview"))
        self.assertEqual(refresh["platforms"]["source"],"unavailable")
        self.assertNotIn("private marker",json.dumps(refresh))
        self.assertEqual(refresh["standards"]["level"],"balanced")

    def test_invalid_or_ambiguous_controls(self):
        self.post(dict(action="overview"),403,**{"X-CompliAhead-CSRF":""})
        for raw in (b'{"action":"overview","action":"set_standard"}',b"null",b"[]",b"{}",b"{",b'{"action":42}'):
            self.post(raw,400)
        self.post(dict(action="overview",extra=True),400)
        self.post(dict(action="personal_exception",minutes=100,revision="unknown"),409)
        self.post(dict(action="set_processing",mode="cloud",url="https://sample.example"),409)
        self.processor.compute.assert_not_called()
        self.reader.assert_not_called()

    def test_save_and_reopen_then_reject_stale_profile(self):
        before = self.post(dict(action="overview"))
        settings = dict(action="set_standard",level="strict",revision=before["standards"]["revision"],
                        line="Sample disclosure")
        self.post(settings | {"override":True},409)
        self.post(settings)
        self.post(settings | {"level":"flexible"},409)
        self.studio = CommandCenterStudio(self.root)
        self.headers["X-CompliAhead-CSRF"] = self.studio.csrf_token
        result = self.post(dict(action="overview"))
        self.assertEqual(result["standards"]["level"],"strict")
        self.assertTrue(result["standards"]["has_line"])
        self.assertNotIn(settings["line"],json.dumps(result))

    def test_processing_needs_consent_and_current_host(self):
        initial = self.post(dict(action="overview"))["processing"]
        action = dict(action="set_processing",mode="hybrid",revision=initial["revision"],authorized=True)
        self.post(action | {"authorized":False},409)
        self.post(action)
        self.processor.compute.assert_not_called()
        hybrid = self.post(dict(action="overview"))["processing"]
        self.assertEqual(hybrid["mode"],"hybrid")
        self.post(dict(action="run_processing",revision=hybrid["revision"]))
        self.processor.compute.assert_called_once()
        request = self.processor.compute.call_args.args[1]
        self.assertEqual([part["area"] for part in request["batch"]],["policy"])
        for name in ("channel","owner","project",str(self.root)):
            self.assertNotIn(name,json.dumps(request))
        self.processor.permission.return_value = None
        self.post(dict(action="run_processing",revision=hybrid["revision"]),409)
        self.processor.compute.assert_called_once()
        self.assertEqual(self.post(dict(action="overview"))["processing"]["status"],"unavailable")

    def test_failure_is_localized_and_payload_is_redacted(self):
        with patch("bootstrap.policy_obligations.snapshot",side_effect=OSError("private path")):
            data = self.post(dict(action="overview"))
        self.assertIsNone(data["obligations"])
        self.assertIsNotNone(data["standards"])
        self.assertNotIn("private path",json.dumps(data))
