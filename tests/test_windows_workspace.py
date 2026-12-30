"""Windows project reads and progress transactions using disposable local projects."""
from contextlib import contextmanager
from hashlib import sha256
import os
from pathlib import Path, PureWindowsPath
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot import binder_organizer, correction_history, media_cache, media_discovery as media
from apps.autopilot import media_index, media_progress as progress
from apps.autopilot.os_service import persist_autopilot_state
from apps.command_center import autopilot_detail_routes as onboarding
from bootstrap import local_metadata, policy_sources, windows_storage as storage, windows_workspace as workspace
from bootstrap.fs_file_lock import FileLockTimeout
from readiness.creator_launch import _audio
from tests.test_windows_storage import _LocalHandles, _WindowsOS


class _Handles(_LocalHandles):
    """POSIX stand-in for file handles. Windows exercises the native API directly."""
    @staticmethod
    @contextmanager
    def source(path):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            yield fd
        finally:
            os.close(fd)

    @staticmethod
    def change_time(fd):
        return os.fstat(fd).st_ctime_ns


def adapt(case):
    if os.name == "posix":
        case.enterContext(patch.object(storage, "_validate_root", return_value=None))
        case.enterContext(patch.object(storage, "native", _Handles))
        windows = _WindowsOS()
        for module in (media, policy_sources, binder_organizer, storage, onboarding, local_metadata):
            case.enterContext(patch.object(module, "os", windows))


class PathTests(unittest.TestCase):
    def test_reject_ambiguous_components(self):
        storage._validate_root(PureWindowsPath("C:/Projects/Café"))
        for part in ("CON.txt", "nul", "COM1.wav", "LPT9", "track.", "file ", "clip:stream", "..", "a?b"):
            with self.subTest(part=part), self.assertRaises(PermissionError):
                storage._validate_root(PureWindowsPath("C:/Projects") / part)


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        adapt(self)
        self.addCleanup(media_index.forget, self.root)
        self.folder = self.root / ".nomos42_data" / "autopilot"
        self.work = self.root / "work"
        self.work.mkdir()
        self.path = self.work / "sample.wav"
        self.asset = _audio(self.path.name, 11)
        self.path.write_bytes(self.asset.data)

    def select(self, name="work"):
        persist_autopilot_state(self.root, dict(watch_scope="workspace_only",
            onboarding_profile=dict(selected_folders=[name])))

    def test_first_onboarding_save_holds_checked_directory_through_write(self):
        original_pin = storage.native.pin
        original_write = onboarding.write_regular_file_atomic
        held = []

        @contextmanager
        def pin(path, *, private=None):
            with original_pin(path, private=private) as directory:
                if path == self.folder and private is False:
                    held.append(path)
                    try:
                        yield directory
                    finally:
                        held.pop()
                else:
                    yield directory

        def write(path, *args, **kwargs):
            self.assertIn(path.parent, held)
            return original_write(path, *args, **kwargs)

        with patch.object(storage.native, "pin", pin), \
                patch.object(onboarding, "write_regular_file_atomic", side_effect=write) as save:
            onboarding.merge_and_save_onboarding_draft(self.root, {"watch_scope": "workspace_only"})
            merged = onboarding.merge_and_save_onboarding_draft(self.root, {"selected_folders": ["work"]})
            self.assertEqual(save.call_count, 2)
        self.assertFalse(held)
        self.assertEqual(merged, {"watch_scope": "workspace_only", "selected_folders": ["work"]})
        with binder_organizer.binder_synthesis_lock(self.root, self.folder):
            self.assertEqual(onboarding.load_onboarding_draft(self.root), merged)

    def test_onboarding_refuses_untrusted_existing_folder_before_writing(self):
        self.folder.mkdir(parents=True)
        original = storage.native.pin

        def reject(path, *, private=None):
            if path == self.folder and private is not None:
                raise PermissionError("Unexpected child permissions")
            return original(path, private=private)

        with patch.object(storage.native, "pin", reject), self.assertRaises(PermissionError):
            onboarding.merge_and_save_onboarding_draft(self.root, {"watch_scope": "workspace_only"})
        self.assertEqual(list(self.folder.iterdir()), [])

    def test_scope_and_digest(self):
        self.assertEqual(progress.advance(self.root), "inactive")
        self.assertFalse(self.folder.parent.exists())
        (self.root / "other.wav").write_bytes(self.asset.data)
        self.select()
        result = media.discover(self.root)
        self.assertEqual(result["status"], "ready")
        self.assertEqual([item["path"] for item in result["items"]], ["work/sample.wav"])
        self.assertEqual(media.read_asset(self.root, "work/sample.wav", self.asset.digest), self.asset.data)
        with self.assertRaises(PermissionError):
            media.read_asset(self.root, "other.wav", self.asset.digest)

    def test_same_size_edit_with_restored_write_time(self):
        self.select()
        self.assertEqual(media.discover(self.root)["items"][0]["digest"], self.asset.digest)
        info = self.path.stat()
        data = self.asset.data[:-1] + bytes([self.asset.data[-1] ^ 1])
        self.path.write_bytes(data)
        os.utime(self.path, ns=(info.st_atime_ns, info.st_mtime_ns))
        self.assertEqual(media.discover(self.root)["items"][0]["digest"], sha256(data).hexdigest())
        with self.assertRaises((ValueError, PermissionError)):
            media.read_asset(self.root, "work/sample.wav", self.asset.digest)

    def test_scope_change_discards_results(self):
        self.select()
        inspect = media._inspect
        def change(data):
            self.select("other")
            return inspect(data)
        with patch.object(media, "_inspect", side_effect=change) as called:
            self.assertEqual(media.discover(self.root)["status"], "unavailable")
            called.assert_called_once()
        self.assertFalse(media.discover(self.root)["items"])

    def test_policy_copy_is_bounded_and_rechecked(self):
        path = self.work / "source.txt"
        path.write_bytes(b"\xef\xbb\xbfSample")
        self.assertEqual(policy_sources._read(self.root, "work/source.txt")[1], "Sample")
        stamp = workspace.version(self.work, path.name)
        with self.assertRaises(ValueError):
            workspace.read(self.work, path.name, stamp, 3)
        path.write_bytes(b"invalid\0")
        with self.assertRaises(ValueError):
            workspace.read(self.work, path.name, stamp, 100)
        with self.assertRaises(ValueError):
            policy_sources._read(self.root, "work/source.txt")
        with self.assertRaises((ValueError, PermissionError)):
            policy_sources._read(self.root, "work/NUL.txt")

    def test_private_summary_and_resume(self):
        self.select()
        self.assertEqual(progress.advance(self.root), "checked")
        media_index.forget(self.root)
        self.assertEqual(progress.snapshot(self.root)["files"], 1)
        with media._workspace(self.root) as ws:
            grant = media._grant(ws)
            markers = frozenset({media_cache.marker("sample")})
            self.assertTrue(media_cache.save(self.root, ws, grant, markers))
            self.assertEqual(media_cache.load(ws, grant), markers)
            self.select("elsewhere")
            self.assertFalse(media_cache.save(self.root, ws, grant, set()))
        self.assertEqual(progress.snapshot(self.root)["state"], "waiting")

    def test_unprotected_progress_refused(self):
        self.select()
        path = self.folder / progress.NAME
        path.write_bytes(b"unprotected")
        if os.name == "posix":
            path.chmod(0o644)
        with self.assertRaises(PermissionError):
            progress._version(self.folder)
        self.assertEqual(progress.snapshot(self.root)["state"], "unavailable")
        self.assertEqual(path.read_bytes(), b"unprotected")

    def test_failures_preserve_previous_progress(self):
        self.select()
        path = self.folder / progress.NAME
        def check():
            pass
        workspace.save(self.folder, path.name, b"first", None, check)
        prior = workspace.private_version(self.folder, path.name)
        with self.assertRaises(ValueError):
            workspace.save(self.folder, path.name, b"stale", None, check)
        with patch.object(storage.os, "fsync", side_effect=OSError), self.assertRaises(OSError):
            workspace.save(self.folder, path.name, b"incomplete", prior, check)
        self.assertEqual(path.read_bytes(), b"first")
        self.assertFalse(list(self.folder.glob(".*.tmp")))

    def test_progress_lock_contention_and_reuse(self):
        self.select()
        with correction_history.locked(self.folder):
            with self.assertRaises(FileLockTimeout), correction_history.locked(self.folder, timeout=0):
                self.fail("Concurrent access")
        with correction_history.locked(self.folder, timeout=0):
            self.assertIsNone(progress._version(self.folder))

    def test_replaced_temporary_path_is_never_installed_or_removed(self):
        self.select()
        def swap():
            temporary, = self.folder.glob(".*.tmp")
            temporary.rename(self.folder / "original")
            temporary.write_bytes(b"other")
        with self.assertRaises(PermissionError):
            workspace.save(self.folder, progress.NAME, b"first", None, swap)
        self.assertFalse((self.folder / progress.NAME).exists())
        remaining, = self.folder.glob(".*.tmp")
        self.assertEqual(remaining.read_bytes(), b"other")
        self.assertEqual((self.folder / "original").read_bytes(), b"first")

    def test_other_metadata_paths_keep_parent_checks(self):
        other = self.folder.parent / "other"
        with patch.object(storage, "initialize_metadata", side_effect=PermissionError), \
                self.assertRaises(PermissionError), binder_organizer.binder_synthesis_lock(self.root, other):
            self.fail("Unchecked metadata")
        self.assertFalse(other.exists())

    def test_existing_ledger_parent_keeps_independent_access_checks(self):
        self.folder.parent.mkdir()
        pin = storage.native.pin
        def guard(path, *, private=None):
            if path == self.folder.parent and private is not None:
                raise PermissionError("Inherited ledger permissions")
            return pin(path, private=private)
        with patch.object(storage.native, "pin", side_effect=guard):
            self.select()
            with self.assertRaises(PermissionError), storage.metadata(self.root, create=False):
                self.fail("Private store accepted inherited permissions")
        def deny_child(path, *, private=None):
            if path == self.folder and private is not None:
                raise PermissionError("Unexpected child permissions")
            return pin(path, private=private)
        with patch.object(storage.native, "pin", side_effect=deny_child):
            self.assertEqual(media.discover(self.root)["status"], "unavailable")
            with self.assertRaises(PermissionError):
                self.select()
