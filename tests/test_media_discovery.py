"""Temporary projects only. No media or project state from outside the fixture."""
from hashlib import sha256
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot import media_discovery as media
from apps.autopilot.os_service import persist_autopilot_state


@unittest.skipUnless(os.name == "posix" and os.scandir in os.supports_fd, "Requires directory descriptors")
class MediaDiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.file = self.put("music/scores/theme.WAV", b"sample")
        self.digest = sha256(b"sample").hexdigest()
        self.state = self.root / ".nomos42_data/autopilot/autopilot_state.json"

    def put(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def select(self, *folders):
        persist_autopilot_state(self.root, dict(watch_scope="workspace_only",
                                               onboarding_profile=dict(selected_folders=list(folders))))

    def test_inactive_missing_or_empty_scope(self):
        with patch.object(media, "_inventory", side_effect=AssertionError("unexpected traversal")):
            self.assertEqual(media.discover(self.root), dict(status="inactive", skipped=0, items=[]))
            self.assertFalse(self.state.parent.exists())
            self.select()
            self.assertEqual(media.discover(self.root)["status"], "inactive")
            with self.assertRaises(PermissionError):
                media.read_asset(self.root, "music/scores/theme.WAV", self.digest)

    def test_selection_deduplicates_roots_and_never_reads_siblings(self):
        self.put("music-other/score.wav", b"sibling")
        self.put("music/notes.txt", b"notes")
        self.select("music/scores/", "music", "music/")
        with patch.object(media, "_inspect", wraps=media._inspect) as inspect:
            snapshot = media.discover(self.root)
            inspect.assert_called_once_with(b"sample")
        self.assertEqual(snapshot["status"], "ready")
        row, = snapshot["items"]
        self.assertEqual(set(row), {"metadata", "path", "digest"})
        self.assertEqual(row["path"], "music/scores/theme.WAV")
        self.assertEqual(row["digest"], self.digest)
        self.assertEqual(media.read_asset(self.root, row["path"], row["digest"]), b"sample")
        with self.assertRaises(PermissionError):
            media.read_asset(self.root, "music-other/score.wav", sha256(b"sibling").hexdigest())

    def test_inventory_and_direct_access_exclude_hidden_private_generated_paths(self):
        persist_autopilot_state(self.root, dict(watch_scope="all_files"))
        for part in ("dist", "build", ".git", ".nomos42_data", "node_modules", "PRIVATE", "generated"):
            self.put(part + "/file.png", b"sample")
            with self.assertRaises(ValueError):
                media.read_asset(self.root, part + "/file.png", self.digest)
        with patch.object(media, "_inspect", wraps=media._inspect) as inspect:
            item, = media.discover(self.root)["items"]
            self.assertEqual(item["path"], "music/scores/theme.WAV")
            inspect.assert_called_once_with(b"sample")
        for path in ("/music/file.png", "../file.png", "music//scores/theme.WAV", "music\\scores\\theme.WAV",
                     "file.txt", "odd\nname.wav", ""):
            with self.assertRaises(ValueError):
                media.read_asset(self.root, path, self.digest)

    def test_metadata_cache_refreshes_on_file_change_and_does_not_supply_bytes(self):
        self.select("music")
        with patch.object(media, "_inspect", wraps=media._inspect) as inspect:
            first, = media.discover(self.root)["items"]
            first["metadata"]["credit"] = "sample"
            again, = media.discover(self.root)["items"]
            self.assertEqual(again["metadata"]["credit"], "")
            self.assertEqual(inspect.call_count, 1)
            before = self.file.stat()
            self.file.write_bytes(b"second")
            os.utime(self.file, ns=(before.st_atime_ns, before.st_mtime_ns))
            with self.assertRaises(ValueError):
                media.read_asset(self.root, first["path"], first["digest"])
            fresh, = media.discover(self.root)["items"]
            self.assertNotEqual(first["digest"], fresh["digest"])
            self.assertEqual(inspect.call_count, 2)

    def test_no_results_if_scope_changes_while_scanning_or_reading(self):
        self.select("music")
        self.put("music/scores/second.wav", b"second")
        inspect = media._inspect
        def change(data):
            self.select()
            return inspect(data)
        with patch.object(media, "_inspect", side_effect=change) as extract:
            self.assertEqual(media.discover(self.root), dict(status="unavailable", items=[], skipped=0))
            self.assertEqual(extract.call_count, 1)
        self.select("music")
        read = media._read
        def revoke(parent, name, version, limit):
            data = read(parent, name, version, limit)
            if name == self.file.name:
                self.select()
            return data
        with patch.object(media, "_read", side_effect=revoke), self.assertRaises(PermissionError):
            media.read_asset(self.root, "music/scores/theme.WAV", self.digest)

    def test_bad_settings_cannot_expand_scope(self):
        self.select("music")
        for content in ("[", "{}", '{"watch_scope":"all_files","watch_scope":"all_files"}'):
            self.state.write_text(content)
            self.assertEqual(media.discover(self.root)["status"], "unavailable")
        for folder in ("..", "/absolute", ".git", "private/sub"):
            self.select(folder)
            self.assertEqual(media.discover(self.root)["status"], "unavailable")

    def test_nonregular_or_multilink_file_is_refused_before_open(self):
        for mode, links in ((stat.S_IFLNK, 1), (stat.S_IFREG, 2), (stat.S_IFIFO, 1)):
            with self.assertRaises(PermissionError):
                media._version(SimpleNamespace(st_mode=mode, st_nlink=links))

    def test_invalid_second_folder_does_not_silently_narrow_scope(self):
        self.select("music", "other")
        self.assertEqual(media.discover(self.root)["status"], "partial")
        self.put("other", b"regular file")
        with patch.object(media, "_inventory", side_effect=AssertionError("unexpected traversal")):
            self.assertEqual(media.discover(self.root)["status"], "unavailable")
            with self.assertRaises(OSError):
                media.read_asset(self.root, "music/scores/theme.WAV", self.digest)

    def test_bounds_report_partial_and_incrementally_fill_inventory(self):
        self.select("music")
        self.put("music/theme.mp3", b"second")
        with patch.object(media, "MAX_SCAN_BYTES", 6):
            first = media.discover(self.root)
            self.assertEqual((first["status"], first["skipped"], len(first["items"])), ("partial", 1, 1))
            second = media.discover(self.root)
            self.assertEqual((second["status"], len(second["items"])), ("ready", 2))
        for cap in ("MAX_FILE_BYTES", "MAX_ENTRIES", "MAX_ITEMS"):
            with patch.object(media, cap, 1):
                snapshot = media.discover(self.root)
                self.assertEqual(snapshot["status"], "partial")
                self.assertLessEqual(len(snapshot["items"]), 1)
                self.assertGreater(snapshot["skipped"], 0)

    def test_unreadable_first_file_does_not_consume_every_pass(self):
        self.select("music")
        self.put("music/second.wav", b"second")
        original = media._read
        attempts = []

        def read(parent, name, version, limit):
            if name.lower().endswith(".wav"):
                attempts.append(name)
                if len(attempts) == 1:
                    raise PermissionError("Retry later")
            return original(parent, name, version, limit)

        with patch.object(media.media_index, "MAX_NEW_FILES", 1), patch.object(media, "_read", side_effect=read):
            initial = media.discover(self.root)
            self.assertEqual((initial["skipped"], initial["pending"]), (2, 1))
            second = media.discover(self.root)
            self.assertEqual((len(second["items"]), second["skipped"]), (1, 1))
            self.assertNotEqual(attempts[0], attempts[1])
            self.assertEqual(media.discover(self.root)["status"], "ready")
            self.assertEqual(attempts[0], attempts[2])

    def test_cache_hit_rechecked_before_returning_results(self):
        self.select("music")
        self.assertEqual(media.discover(self.root)["status"], "ready")
        walk = media._walk

        def changed(*args):
            yield from walk(*args)
            self.file.write_bytes(b"changed")

        with patch.object(media, "_walk", side_effect=changed):
            self.assertEqual(media.discover(self.root), dict(status="unavailable", items=[], skipped=0))
        self.assertNotIn(self.root, media.media_index._projects)
