"""Local resumption, access boundaries and fresh checks on generated data."""
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from apps.autopilot import live_monitor, media_cache, media_discovery as media, media_documents as docs, media_index
from apps.autopilot.credit_monitor import project_media
from apps.autopilot.os_service import persist_autopilot_state
from apps.command_center.server import CommandCenterStudio
from bootstrap.policy_review import agent_summary


@unittest.skipUnless(os.name == "posix" and os.scandir in os.supports_fd, "Requires directory descriptors")
class CacheTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.folder = self.root / "collection"
        self.folder.mkdir()
        self.cache = self.root / ".nomos42_data/autopilot" / media_cache.NAME
        self.addCleanup(media_index.forget, self.root)

    def select(self, *folders):
        persist_autopilot_state(self.root, dict(watch_scope="workspace_only",
                                               onboarding_profile=dict(selected_folders=list(folders))))

    def pair(self, n):
        raw = f"private audio {n}".encode()
        (self.folder / f"{n}.wav").write_bytes(raw)
        (self.folder / f"{n}.receipt.txt").write_text("private receipt\nsha256: " + sha256(raw).hexdigest())

    def test_inactive_and_read_only_calls_do_not_create_progress(self):
        self.pair(1)
        self.assertEqual(project_media(self.root, persist=True)["status"], "inactive")
        self.assertFalse(self.cache.parent.exists())
        self.select("collection")
        agent_summary(self.root)
        self.assertEqual(project_media(self.root)["status"], "ready")
        self.assertFalse(self.cache.exists())
        live_monitor.tick(self.root)
        self.assertTrue(self.cache.is_file())
        before = self.cache.stat().st_mtime_ns
        with patch.object(media_cache, "save", side_effect=AssertionError):
            live_monitor.tick(self.root)
        self.assertEqual(before, self.cache.stat().st_mtime_ns)
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(self.cache.stat().st_mode), 0o600)
        raw = self.cache.read_bytes()
        self.assertEqual(len(raw), 4 * 32)
        for value in (b"collection", b"1.wav", b"private audio", b"receipt", sha256(b"private audio 1").digest()):
            self.assertNotIn(value, raw)

    def test_new_process_prioritizes_changed_versions_and_rechecks_the_rest(self):
        self.select("collection")
        for n in range(3):
            self.pair(n)
        self.assertEqual(project_media(self.root, persist=True)["status"], "ready")
        (self.folder / "1.wav").write_bytes(b"new demo")
        (self.folder / "2.receipt.txt").write_text("sha256: " + "f" * 64)
        code = """
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from apps.autopilot import media_index
from apps.autopilot.credit_monitor import project_media
media_index.MAX_NEW_FILES = 1
root = Path(sys.argv[2])
first = project_media(root, persist=True)
assert first["status"] == "partial" and first["pending"] == 4
assert first["awaiting"] == ["collection/0.wav", "collection/2.wav"]
assert [row["path"] for row in first["items"]] == ["collection/1.wav"]
assert first["items"][0]["document_review"] is True
assert [path for path, _ in media_index._projects[root].documents] == ["collection/2.receipt.txt"]
assert project_media(root, persist=True)["pending"] == 2
final = project_media(root, persist=True)
assert final["status"] == "ready" and "awaiting" not in final
assert [row["document_review"] for row in final["items"]] == [False, True, True]
"""
        run = subprocess.run([sys.executable, "-I", "-B", "-c", code, str(ROOT), str(self.root)],
                             cwd=self.root, capture_output=True, timeout=20)
        self.assertEqual(run.returncode, 0, run.stderr[:500])

    def test_restart_prioritizes_unfinished_files(self):
        self.select("collection")
        for n in range(5):
            self.pair(n)
        with patch.object(media_index, "MAX_NEW_FILES", 2):
            first = project_media(self.root, persist=True)
            media_index.forget(self.root)
            second = project_media(self.root, persist=True)
            first_paths = {row["path"] for row in first["items"]}
            self.assertEqual(set(second["awaiting"]), first_paths)
            self.assertFalse(first_paths & {row["path"] for row in second["items"]})
            media_index.forget(self.root)
            third = project_media(self.root, persist=True)
            self.assertEqual(len(third["awaiting"]), 3)
            self.assertEqual(third["status"], "partial")
            self.assertTrue(all(row["document_review"] for row in third["items"]))

    def test_untrusted_progress_cannot_supply_a_credit_or_mask_a_conflict(self):
        self.select("collection")
        self.pair(1)
        (self.folder / "1.receipt.txt").write_text("sha256: " + "a" * 64)
        with media._workspace(self.root) as ws:
            grant = media._grant(ws)
            with media._directory(ws, ("collection",)) as parent:
                forged = {media_cache.marker(("collection/" + name, media._stat(parent, name)))
                          for name in ("1.wav", "1.receipt.txt")}
            self.assertTrue(media_cache.save(self.root, ws, grant, forged))
        with patch.object(media, "_inspect", wraps=media._inspect) as a, patch.object(docs, "_inspect", wraps=docs._inspect) as d:
            result = project_media(self.root, persist=True)
            self.assertEqual((a.call_count, d.call_count), (1, 1))
            self.assertTrue(result["items"][0]["document_review"])
            self.assertEqual(result["items"][0]["documents"][0]["basis"], "stale")

    def test_corrupt_and_oversized_progress_cost_only_a_rescan(self):
        self.select("collection")
        self.pair(1)
        project_media(self.root, persist=True)
        expected = self.cache.read_bytes()
        for payload in (b"", b"invalid", expected[:-1] + bytes([expected[-1] ^ 1]), b"x" * (media_cache._LIMIT + 1)):
            media_index.forget(self.root)
            self.cache.write_bytes(payload)
            with patch.object(media, "_inspect", wraps=media._inspect) as inspect:
                self.assertEqual(project_media(self.root, persist=True)["status"], "ready")
                self.assertEqual(inspect.call_count, 1)
                self.assertEqual(self.cache.read_bytes(), expected)

    def test_storage_failure_unexpected_target_and_withdrawn_scope(self):
        self.select("collection")
        self.pair(1)
        with patch.object(media_cache.os, "replace", side_effect=PermissionError):
            self.assertEqual(project_media(self.root, persist=True)["status"], "ready")
        self.assertEqual(list(self.cache.parent.glob(".media-progress-*")), [])
        self.assertFalse(self.cache.exists())
        self.cache.mkdir()
        media_index.forget(self.root)
        self.assertEqual(project_media(self.root, persist=True)["status"], "ready")
        self.assertTrue(self.cache.is_dir())
        self.select()
        self.assertEqual(project_media(self.root, persist=True)["status"], "inactive")
        self.assertNotIn(self.root, media_index._projects)

    def test_scope_replacement_discards_old_progress(self):
        self.select("collection")
        self.pair(1)
        self.pair(2)
        project_media(self.root, persist=True)
        media_index.forget(self.root)
        self.select()
        self.select("collection")
        with patch.object(media_index, "MAX_NEW_FILES", 1):
            result = project_media(self.root, persist=True)
            self.assertEqual(result["status"], "partial")
            self.assertNotIn("awaiting", result)

    def test_over_capacity_retains_review_and_stable_rows(self):
        self.select("collection")
        for n in range(3):
            self.pair(n)
        project_media(self.root, persist=True)
        media_index.forget(self.root)
        (self.folder / "new.wav").write_bytes(b"new")
        with patch.object(media, "MAX_ITEMS", 3), patch.object(media_index, "MAX_NEW_FILES", 1):
            for _ in range(3):
                latest = project_media(self.root, persist=True)
            self.assertEqual(latest["status"], "partial")
            self.assertNotIn("pending", latest)
            self.assertIn("collection/new.wav", {row["path"] for row in latest["items"]})
            self.assertTrue(all(row["document_review"] for row in latest["items"]))
            self.assertEqual(latest, project_media(self.root, persist=True))

    def test_bounded_receipt_joins_do_not_return_ready_on_overflow(self):
        self.select("collection")
        self.pair(1)
        for limit in ("MAX_COMPARISONS", "MAX_LINK_TEXT"):
            with patch.object(docs, limit, 0):
                result = project_media(self.root, persist=True)
                self.assertEqual(result["status"], "partial")
                self.assertTrue(result["items"][0]["document_review"])

    def test_pending_preview_cannot_be_used_as_a_record(self):
        self.select("collection")
        for n in range(4):
            self.pair(n)
        project_media(self.root, persist=True)
        media_index.forget(self.root)
        studio = CommandCenterStudio(self.root)
        studio.connections.select("youtube_studio", "demo", enabled=True)
        headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430", "X-CompliAhead-CSRF": studio.csrf_token}
        with patch.object(media_index, "MAX_NEW_FILES", 1):
            code, _, raw = studio.dispatch_request("GET", "/api/project-media", headers, b"")
            self.assertEqual(code, 200)
            result = json.loads(raw)
            self.assertEqual((result["status"], result["pending"]), ("partial", 6))
            waiting = [row for row in result["items"] if row.get("awaiting_check")]
            self.assertEqual(len(waiting), 3)
            self.assertTrue(all(set(row) == {"path", "status", "awaiting_check", "document_review"} for row in waiting))
            self.assertTrue(all(row["document_review"] and row["status"] == "review" for row in result["items"]))
            attempt = dict(action="record", provider="youtube_studio", account="demo", revision="",
                           status="ownership_declared", reference="", attribution="")
            self.assertEqual(studio.dispatch_request("POST", "/api/project-media", headers, json.dumps(attempt).encode())[0], 409)
