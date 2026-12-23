"""Offline worker checks in private, disposable projects with synthetic media."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from apps.autopilot import live_monitor, media_index, media_progress as progress
from apps.autopilot.os_service import persist_autopilot_state
from bootstrap.attribution_library import AttributionLibrary
from bootstrap.creator_connections import CreatorConnections
from bootstrap.fs_file_lock import exclusive_file_lock
from bootstrap.release_assets import EvidenceStatus, RightsEvidence
from readiness.creator_launch import _audio


@unittest.skipUnless(os.name == "posix" and os.scandir in os.supports_fd, "Directory descriptors required")
class ProgressTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.directory = self.root / ".nomos42_data/autopilot"
        self.path = self.directory / progress.NAME
        self.addCleanup(media_index.forget, self.root)
        self.asset = _audio("local.wav", 14)
        self.folder = self.root / "work"
        self.folder.mkdir()
        (self.folder / self.asset.name).write_bytes(self.asset.data)

    def select(self, folder="work"):
        persist_autopilot_state(self.root, dict(watch_scope="workspace_only",
            onboarding_profile=dict(selected_folders=[folder])))

    def record(self, expires_at=None):
        self.select()
        self.connections = CreatorConnections(self.root)
        self.connections.select("youtube_studio", "sample-channel", enabled=True)
        self.library = AttributionLibrary(self.root)
        self.evidence = RightsEvidence(EvidenceStatus.LICENSED, "sample proof", frozenset({"video"}),
            "Sample wording", requires_attribution=True, account="sample-channel", destination="youtube_studio",
            asset_sha256=self.asset.digest, expires_at=expires_at)
        self.library.record(self.evidence)

    def test_no_scope_and_replaced_scope(self):
        self.assertEqual(progress.advance(self.root), "inactive")
        self.assertEqual(progress.snapshot(self.root), {"state":"inactive"})
        self.assertFalse(self.directory.exists())
        self.select()
        self.assertEqual(progress.snapshot(self.root), {"state":"waiting"})
        self.assertFalse(self.path.exists())
        self.assertEqual(progress.advance(self.root), "checked")
        (self.root / "other").mkdir()
        self.select("other")
        self.assertEqual(progress.snapshot(self.root), {"state":"waiting"})
        self.assertEqual(progress.advance(self.root), "checked")
        self.assertEqual(progress.snapshot(self.root)["files"], 0)

    def test_counts_only_and_throttling(self):
        self.record()
        with patch.object(progress.credits, "project_media", wraps=progress.credits.project_media) as read:
            live_monitor.tick(self.root)
            before = self.path.stat()
            live_monitor.tick(self.root)
            current = progress.snapshot(self.root)
            self.assertEqual(read.call_count, 1)
        self.assertEqual((current["files"], current["prepared"], current["review"]), (1,1,0))
        self.assertEqual(before.st_mtime_ns, self.path.stat().st_mtime_ns)
        self.assertEqual(before.st_mode & 0o777, 0o600)
        self.assertEqual(set(current), {"state","files","pending","review","prepared","checked","revision"})
        for value in (str(self.root),self.asset.name,self.asset.digest,"sample-channel","sample proof","Sample wording"):
            self.assertNotIn(value, self.path.read_text())
        self.library.withdraw(self.evidence)
        self.assertEqual(progress.snapshot(self.root), {"state":"waiting"})

    def test_expired_permission_and_clock_change(self):
        start = 1850000000
        self.record(datetime.fromtimestamp(start+12,timezone.utc))
        with patch.object(progress.time,"time",return_value=start) as clock, \
                patch.object(progress.time,"monotonic",return_value=10) as elapsed:
            self.assertEqual(progress.advance(self.root),"checked")
            self.assertEqual(progress.snapshot(self.root)["prepared"],1)
            clock.return_value += 13
            elapsed.return_value += 13
            self.assertEqual(progress.snapshot(self.root),{"state":"waiting"})
            self.assertEqual(progress.advance(self.root),"checked")
            report = progress.snapshot(self.root)
            self.assertEqual((report["prepared"],report["review"]),(0,1))
            for now in (start+300,start-1):
                clock.return_value = now
                self.assertEqual(progress.snapshot(self.root),{"state":"stale"})

    def test_same_counts_new_bytes_and_unchanged_heartbeat(self):
        self.select()
        with patch.object(progress.time,"time",return_value=1850000000) as clock, \
                patch.object(progress.time,"monotonic",return_value=10) as elapsed:
            def step():
                clock.return_value += 65
                elapsed.return_value += 65
                self.assertEqual(progress.advance(self.root),"checked")
                return progress.snapshot(self.root)
            first = step()
            same = step()
            self.assertNotEqual(first["checked"],same["checked"])
            self.assertEqual(first["revision"],same["revision"])
            (self.folder / self.asset.name).write_bytes(_audio("changed.wav",99).data)
            changed = step()
            self.assertEqual(first["files"],changed["files"])
            self.assertNotEqual(first["revision"],changed["revision"])

    def test_incomplete_inventory_and_changed_scope(self):
        self.record()
        (self.folder / "extra.wav").write_bytes(_audio("extra.wav", 42).data)
        with patch.object(media_index,"MAX_NEW_FILES",1), patch.object(progress.time,"monotonic",return_value=20) as tick:
            self.assertEqual(progress.advance(self.root),"indexing")
            data = progress.snapshot(self.root)
            self.assertEqual((data["pending"],data["prepared"],data["review"]),(1,0,0))
            tick.return_value += 4
            self.assertEqual(progress.advance(self.root),"checked")
            self.assertEqual(progress.snapshot(self.root)["files"],2)
            tick.return_value += 32
            original = progress.credits.project_media
            def changed(*args,**kwargs):
                data = original(*args,**kwargs)
                (self.root / "different").mkdir()
                self.select("different")
                return data
            with patch.object(progress.credits,"project_media",side_effect=changed):
                self.assertEqual(progress.advance(self.root),"unavailable")
            self.assertEqual(progress.snapshot(self.root),{"state":"waiting"})

    def test_concurrent_worker_and_corrupt_state(self):
        self.record()
        with exclusive_file_lock(self.directory / "media-summary.lock"):
            self.assertEqual(progress.advance(self.root),"busy")
            self.assertFalse(self.path.exists())
        self.path.write_text("not a summary")
        self.path.chmod(0o600)
        self.assertEqual(progress.snapshot(self.root),{"state":"unavailable"})
        self.assertEqual(progress.advance(self.root),"checked")
        self.assertEqual(progress.snapshot(self.root)["files"],1)
        self.path.chmod(0o644)
        self.assertEqual(progress.snapshot(self.root),{"state":"unavailable"})

    def test_restart_checks_current_bytes_and_stored_counts_cannot_grant_use(self):
        self.record()
        self.assertEqual(progress.advance(self.root),"checked")
        (self.folder / self.asset.name).write_bytes(_audio("new.wav",39).data)
        script = """
import sys,json
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from apps.autopilot import media_progress as p
root=Path(sys.argv[2])
print(json.dumps([p.advance(root),p.snapshot(root)]))
"""
        output = subprocess.check_output([sys.executable,"-I","-B","-c",script,str(ROOT),str(self.root)],timeout=20)
        state, report = json.loads(output)
        self.assertEqual((state,report["prepared"]),("checked",0))
        stored = json.loads(self.path.read_bytes())
        stored["prepared"] = 1
        self.path.write_text(json.dumps(stored))
        self.assertEqual(progress.snapshot(self.root), {"state":"unavailable"})
        selection = (_audio("new.wav",39).digest,)
        self.assertEqual(progress.credits.snapshot(self.root, selection)["rows"][0]["status"], "review")

    def test_idle_studio_and_local_worker_do_not_both_start_scans(self):
        from unittest.mock import Mock
        studio = Mock(workspace_root=self.root)
        flag = Mock()
        flag.is_set.return_value = False
        flag.wait.return_value = True
        with patch.object(progress,"advance") as scan, \
             patch("apps.autopilot.background_status.observed",return_value="running") as owner, \
             patch("apps.autopilot.binder_organizer.background_worker_status") as worker:
            live_monitor.studio_loop(studio,flag)
            owner.return_value = "unobserved"
            worker.return_value = {"worker_running":True}
            live_monitor.studio_loop(studio,flag)
            scan.assert_not_called()
            worker.return_value = {"worker_running":False}
            live_monitor.studio_loop(studio,flag)
            scan.assert_called_once_with(self.root)

    def test_conflict_on_one_destination_keeps_other_match(self):
        from dataclasses import replace
        self.record()
        self.connections.select("website","https://sample.example",enabled=True)
        other = replace(self.evidence, destination="website", account="https://sample.example",
                        uses=frozenset({"website"}), status=EvidenceStatus.CONFLICT)
        self.library.record(other)
        self.assertEqual(progress.advance(self.root),"checked")
        result = progress.snapshot(self.root)
        self.assertEqual((result["prepared"],result["review"]),(1,1))
