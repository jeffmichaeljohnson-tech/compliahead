"""Processing choices require both local opt-in and a current trusted host."""
from dataclasses import replace
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot import processing_worker
from apps.autopilot.os_service import persist_autopilot_state
from bootstrap import processing_modes as modes


class Processor:
    def __init__(self, root):
        self.grant = modes.Permission("Example processor","creator","sample",modes.scope(root),
                                      "grant1",int(time.time())+600,("hybrid","cloud"))
        self.sent = []

    def permission(self, root):
        return self.grant

    def compute(self, grant, request):
        if grant != self.grant:
            raise PermissionError
        self.sent.append(request)
        return processing_worker.evaluate_batch(request)


class Project:
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        persist_autopilot_state(self.root, dict(watch_scope="all_files", installed=False))
        self.host = Processor(self.root)

    def choose(self, mode, **extra):
        current = modes.snapshot(self.root, self.host)
        data = dict(action="set_processing",revision=current["revision"],mode=mode,authorized=mode!="local")
        return modes.update(self.root, data | extra, self.host)


class ProcessingTests(Project,unittest.TestCase):
    def test_local_default_and_no_browser_target(self):
        self.assertEqual(modes.snapshot(self.root)["available"],["local"])
        self.assertEqual(modes.snapshot(self.root,self.host)["mode"],"local")
        for extra in (dict(authorized=1),dict(authorized=False),dict(url="https://demo.example")):
            with self.assertRaises(ValueError):
                self.choose("hybrid",**extra)
        self.assertEqual(self.choose("hybrid")["status"],"ready")
        self.assertEqual(modes.snapshot(self.root)["status"],"unavailable")
        self.assertEqual(self.choose("local")["mode"],"local")
        self.assertFalse(self.host.sent)

    def test_expiration_reconnection_and_wrong_actor(self):
        before = self.choose("cloud")
        original = self.host.grant
        for fields in (dict(actor="another"),dict(project="other"),dict(revision="new"),
                       dict(expires=int(time.time())),dict(scope="other"),dict(modes=("hybrid",))):
            self.host.grant = replace(original,**fields)
            self.assertEqual(modes.snapshot(self.root,self.host)["status"],"unavailable")
            with self.assertRaises(ValueError):
                self.choose("cloud",revision=before["revision"])
        self.assertFalse(self.host.sent)
        path = self.root/".nomos42_data/creator/processing.json"
        if os.name == "nt":
            from bootstrap.windows_access import regular
            with regular(path, os.O_RDONLY) as fd:
                self.assertEqual(os.fstat(fd).st_nlink, 1)
        else:
            self.assertEqual(path.stat().st_mode & 0o777,0o600)
        for term in ("Example processor","grant1","sample"):
            self.assertNotIn(term,path.read_text())

    def test_rescope_requires_new_confirmation(self):
        self.choose("hybrid")
        persist_autopilot_state(self.root,dict(watch_scope="workspace_only",installed=False,
            onboarding_profile=dict(selected_folders=["selected"])))
        self.assertEqual(modes.snapshot(self.root,self.host)["status"],"unavailable")
