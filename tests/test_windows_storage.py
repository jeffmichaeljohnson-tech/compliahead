"""Exercise native storage on Windows and its transaction logic on other hosts."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
import os
from pathlib import Path, PureWindowsPath
import stat
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bootstrap import attribution_library, policy_monitor, windows_access, windows_storage
from bootstrap.jurisdiction_rules import DEFAULT_FACTS
from bootstrap.release_assets import EvidenceStatus, RightsEvidence


class AccessTests(unittest.TestCase):
    def test_only_local_drive_paths(self):
        windows_storage._validate_root(PureWindowsPath(r"C:\projects\example"))
        for path in (r"C:relative", r"\\host\share\project", r"\\?\C:\project",
                     r"C:\project\..", r"C:\project:other", r"C:\ambiguous."):
            with self.subTest(path=path), self.assertRaises(PermissionError):
                windows_storage._validate_root(PureWindowsPath(path))

    def test_owner_and_access_entries(self):
        check = windows_access._check_acl
        own = (0, 0, 0x1F01FF, "owner")
        read = (0, 0, 0x120089, "other")
        write = (0, 0, 2, "other")
        check("owner", "owner", True, [own], private=True)
        check("owner", "owner", False, [own, read], private=False)
        for owner, protected, entries, private in (
            ("owner", False, [own], True), ("other", True, [own], True),
            ("owner", True, [], True), ("owner", True, [own, read], True),
            ("owner", True, [own, write], False), ("owner", True, [own, (5, 0, 1, "x")], False),
        ):
            with self.subTest(entries=entries), self.assertRaises(PermissionError):
                check("owner", owner, protected, entries, private=private)

    def test_object_checks_close_unusable_handles(self):
        for attributes, links in ((stat.FILE_ATTRIBUTE_REPARSE_POINT, 1),
                                  (stat.FILE_ATTRIBUTE_DIRECTORY, 1), (0, 2), (0, 0)):
            def info(handle, pointer):
                pointer._obj.attributes = attributes
                pointer._obj.links = links
                return True

            with patch.object(windows_access, "_info", info, create=True), \
                    patch.object(windows_access, "_close", create=True) as close:
                with self.assertRaises(PermissionError):
                    windows_access._checked(123, directory=False, private=True)
                close.assert_called_once_with(123)


class _WindowsOS:
    name = "nt"

    def __getattr__(self, name):
        return getattr(os, name)


class _LocalHandles:
    """Use POSIX ownership, modes and locks. Native DACL checks require Windows."""
    @staticmethod
    @contextmanager
    def pin(path, *, private=None):
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise PermissionError("Not a directory")
        if private is not None and (info.st_uid != os.geteuid() or info.st_mode & (0o077 if private else 0o022)):
            raise PermissionError("Unexpected test directory access")
        yield path

    @staticmethod
    def make_directory(path):
        path.mkdir(mode=0o700)

    @staticmethod
    @contextmanager
    def regular(path, flags):
        fd = os.open(path, flags | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or info.st_uid != os.geteuid() or info.st_mode & 0o077):
                raise PermissionError("Expected a private test file")
            yield fd
        finally:
            os.close(fd)


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        if os.name == "posix":
            self.enterContext(patch.object(windows_storage, "_validate_root", return_value=None))
            self.enterContext(patch.object(windows_storage, "native", _LocalHandles))
            for module in (attribution_library, policy_monitor, windows_storage):
                self.enterContext(patch.object(module, "os", _WindowsOS()))
            self.enterContext(patch.object(windows_access, "regular", _LocalHandles.regular))
        self.monitor = policy_monitor.PolicyMonitor(self.root)
        self.library = attribution_library.AttributionLibrary(self.root)
        self.state = dict(scope="b" * 64, states=["CA"], facts=dict(DEFAULT_FACTS), baseline={}, latest={},
                          checked_at=None, incomplete=False)
        self.entry = RightsEvidence(EvidenceStatus.UNRESOLVED, "sample", asset_sha256="a" * 64,
                                    attribution="Café\r\nStudio")

    def test_absent_reads_never_create_files(self):
        for create_metadata in (False, True):
            if create_metadata:
                windows_storage.native.make_directory(self.root / ".nomos42_data")
            before = set(self.root.rglob("*"))
            self.assertIsNone(self.monitor.read())
            self.assertEqual(self.library.index().records, ())
            self.assertEqual(set(self.root.rglob("*")), before)

    def test_first_writer_provisions_metadata_for_other_stores(self):
        from apps.autopilot import binder_organizer
        from bootstrap import creator_connections, creator_standards
        if os.name == "posix":
            for module in (binder_organizer, creator_connections, creator_standards):
                self.enterContext(patch.object(module, "os", _WindowsOS()))
        for first in ("binder", "connections", "standard"):
            root = self.root / first
            root.mkdir()
            base = root / ".nomos42_data"
            with self.subTest(first=first):
                if first == "binder":
                    with binder_organizer.binder_synthesis_lock(root, base / "autopilot"):
                        self.assertTrue(base.is_dir())
                elif first == "connections":
                    creator_connections.CreatorConnections(root).select("youtube_studio", "sample-channel", enabled=True)
                else:
                    revision = creator_standards.snapshot(root)["revision"]
                    creator_standards.update(root, dict(action="set_standard", revision=revision, level="strict"))
                    self.assertEqual(creator_standards.snapshot(root)["level"], "strict")
                with windows_storage.native.pin(base, private=True):
                    self.assertTrue(base.is_dir())
                policy_monitor.PolicyMonitor(root).write(self.state, None)
                attribution_library.AttributionLibrary(root).record(self.entry)

    def test_shared_preference_cannot_be_read_or_replaced(self):
        from bootstrap import creator_standards
        if os.name == "posix":
            self.enterContext(patch.object(creator_standards, "os", _WindowsOS()))
        revision = creator_standards.snapshot(self.root)["revision"]
        request = dict(action="set_standard", revision=revision, level="strict")
        current = creator_standards.update(self.root, request)
        path = self.root / ".nomos42_data/creator/standard.json"
        saved = path.read_bytes()
        if os.name == "nt":
            path.unlink()
            path.write_bytes(saved)  # Inherited access on a new file.
        else:
            path.chmod(0o644)
        with self.assertRaises(PermissionError):
            creator_standards.snapshot(self.root)
        with self.assertRaises(PermissionError):
            creator_standards.update(self.root, dict(action="set_standard", revision=current["revision"], level="balanced"))
        self.assertEqual(path.read_bytes(), saved)

    def test_installer_provisions_metadata_before_ledger(self):
        from bootstrap import project_installer
        if os.name == "posix":
            self.enterContext(patch.object(project_installer, "os", _WindowsOS()))
        original = project_installer.PersistentWormLedgerFIM
        base = self.root / ".nomos42_data"

        def open_ledger(root):
            self.assertTrue(base.is_dir())
            with windows_storage.native.pin(base, private=True):
                return original(root)

        with patch.object(project_installer, "PersistentWormLedgerFIM", side_effect=open_ledger) as ledger:
            report = project_installer.bootstrap_project(self.root, answers_override=dict(
                project_mode="GREENFIELD", actor_role="creator", compliance_tier="shield",
                regional_industry_packs=["general_software"], core_values_mode="statutory_floor_only",
                covenant_confirmation="I ACCEPT"))
        ledger.assert_called_once_with(self.root)
        self.assertEqual(report["status"], "BOOTSTRAPPED")
        self.assertEqual(self.monitor.write(self.state, None), self.monitor.read())
        self.library.record(self.entry)
        self.assertEqual(self.library.index().records, (self.entry,))

    def test_existing_metadata_with_rejected_access_remains_untouched(self):
        from bootstrap import project_installer
        if os.name == "posix":
            self.enterContext(patch.object(project_installer, "os", _WindowsOS()))
        folder = self.root / ".nomos42_data"
        folder.mkdir()
        existing = folder / "existing"
        existing.write_bytes(b"keep")
        pin = windows_storage.native.pin

        def reject(path, *, private=None):
            if path == folder and private is not None:
                raise PermissionError("folder access")
            return pin(path, private=private)

        with patch.object(windows_storage.native, "pin", side_effect=reject):
            with patch.object(project_installer, "PersistentWormLedgerFIM",
                              side_effect=AssertionError("Unexpected ledger access")) as ledger:
                with self.assertRaisesRegex(PermissionError, "folder access"):
                    project_installer.bootstrap_project(self.root, questionnaire_result={"project_mode": "GREENFIELD"})
                ledger.assert_not_called()
            with self.assertRaisesRegex(PermissionError, "folder access"):
                windows_storage.initialize_metadata(self.root)
            with self.assertRaisesRegex(PermissionError, "folder access"):
                with windows_storage.creator_directory(self.root, create=True):
                    self.fail("Unexpected access")
        self.assertEqual(list(folder.iterdir()), [existing])
        self.assertEqual(existing.read_bytes(), b"keep")

    def test_concurrent_writers_and_stale_revision(self):
        def write(i):
            self.library.record(replace(self.entry, reference=str(i)))
            try:
                return self.monitor.write(self.state, None)
            except policy_monitor.StaleReview:
                return None

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(write, range(8)))
        self.assertEqual([r for r in results if r], [self.monitor.read()])
        self.assertCountEqual(self.library.index().records, [replace(self.entry, reference=str(i)) for i in range(8)])
        self.library.withdraw(replace(self.entry, reference="2"))
        self.assertEqual(len(self.library.index().records), 7)

    def test_interrupted_initial_save_can_be_retried(self):
        with patch.object(os, "replace", side_effect=OSError("simulated interruption")):
            with self.assertRaises(OSError):
                self.monitor.write(self.state, None)
        self.assertIsNone(self.monitor.read())
        self.assertEqual(self.monitor.write(self.state, None), self.monitor.read())
        self.assertEqual(list(self.root.rglob("*.tmp")), [])

    def test_missing_lock_cannot_be_treated_as_empty(self):
        self.library.record(self.entry)
        lock = self.root / ".nomos42_data/attribution/attribution_library.lock"
        lock.unlink()
        with self.assertRaises(PermissionError):
            self.library.index()
        self.assertFalse(lock.exists())

    def test_updates_do_not_recreate_missing_or_empty_locks(self):
        self.library.record(self.entry)
        current = self.monitor.write(self.state, None)
        base = self.root / ".nomos42_data"
        for relative, snapshot, update in (
            ("attribution/attribution_library.lock", "attribution/attribution_library.json",
             lambda: self.library.record(replace(self.entry, reference="new"))),
            ("policy-review.lock", "policy-review/state.json",
             lambda: self.monitor.write(self.state, current["revision"])),
        ):
            lock = base / relative
            before = (base / snapshot).read_bytes()
            lock.write_bytes(b"")
            with self.subTest(relative=relative, empty=True):
                with self.assertRaises(PermissionError):
                    update()
                self.assertEqual(lock.read_bytes(), b"")
                self.assertEqual((base / snapshot).read_bytes(), before)
            lock.unlink()
            with self.subTest(relative=relative, empty=False):
                with self.assertRaises(PermissionError):
                    update()
                self.assertFalse(lock.exists())
                self.assertEqual((base / snapshot).read_bytes(), before)

    def test_stale_operations_leave_empty_stores_unchanged(self):
        with windows_storage.metadata(self.root, create=True) as base:
            with windows_storage.directory(base / "attribution", create=True):
                pass
        before = set(self.root.rglob("*"))
        with self.assertRaises(policy_monitor.StaleReview):
            self.monitor.write(self.state, "e" * 32)
        with self.assertRaises(ValueError):
            self.library.withdraw(self.entry)
        self.assertEqual(set(self.root.rglob("*")), before)

    def test_snapshot_open_error_never_resets_store(self):
        self.library.record(self.entry)
        current = self.monitor.write(self.state, None)
        # Simulate a missing object between the locked check and the open.
        with patch.object(attribution_library, "_regular_file", side_effect=FileNotFoundError):
            with self.assertRaisesRegex(ValueError, "snapshot disappeared"):
                self.library.index()
            with self.assertRaisesRegex(ValueError, "snapshot disappeared"):
                self.library.record(replace(self.entry, reference="new"))
        with patch.object(policy_monitor, "_directory", side_effect=FileNotFoundError):
            with self.assertRaisesRegex(ValueError, "directory disappeared"):
                self.monitor.read()
            with self.assertRaisesRegex(ValueError, "directory disappeared"):
                self.monitor.write(self.state, None)
        self.assertEqual(self.library.index().records, (self.entry,))
        self.assertEqual(self.monitor.read(), current)

    def test_corrupt_state_preserved(self):
        current = self.monitor.write(self.state, None)
        path = self.root / ".nomos42_data/policy-review/state.json"
        path.write_bytes(b"{")
        with self.assertRaises(ValueError):
            self.monitor.write(self.state, current["revision"])
        self.assertEqual(path.read_bytes(), b"{")

    def test_interrupted_update_preserves_both_snapshots(self):
        current = self.monitor.write(self.state, None)
        self.library.record(self.entry)
        with patch.object(os, "fsync", side_effect=OSError("simulated flush error")):
            with self.assertRaises(OSError):
                self.library.withdraw(self.entry)
            with self.assertRaises(OSError):
                self.monitor.write(self.state, current["revision"])
        self.assertEqual(self.library.index().records, (self.entry,))
        self.assertEqual(self.monitor.read(), current)
        self.assertEqual(list(self.root.rglob("*.tmp")), [])
