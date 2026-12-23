"""Exercise selection boundaries using disposable sibling projects."""
from io import BytesIO
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.autopilot.binder_organizer import AutopilotBackgroundWorker, AutopilotOrganizer
from apps.autopilot.os_service import persist_autopilot_state
from apps.autopilot.workspace_scope import (
    FolderScopeError, compute_scope_mtime_digest, load_saved_autopilot_settings, normalize_selected_folders,
)
from bootstrap.repo_recon import scan_target_project


class ScopeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        for folder in ("site", "site/sub", "site-other"):
            directory = self.root / folder
            directory.mkdir()
            (directory / "file.py").write_text("sample = 1")

    def select(self, *folders):
        persist_autopilot_state(self.root, {"watch_scope": "workspace_only",
            "onboarding_profile": {"selected_folders": list(folders)}})

    def test_empty_restricted_scope_never_walks_the_project(self):
        self.assertEqual(scan_target_project(self.root)["source_file_count"], 3)
        with patch("os.walk", side_effect=AssertionError("Unexpected project walk")):
            result = scan_target_project(self.root, selected_folders=[])
            compute_scope_mtime_digest(self.root, [], "workspace_only")
        self.assertEqual(result["source_files"], [])

    def test_visit_only_the_selected_tree_once(self):
        seen = []
        original = Path.open

        def observe(path, *args, **kwargs):
            if path.suffix == ".py":
                seen.append(path.relative_to(self.root).as_posix())
            return original(path, *args, **kwargs)

        with patch.object(Path, "open", observe):
            scanned = scan_target_project(self.root, selected_folders=["site/sub", "site/", "site"])
        self.assertEqual(seen, ["site/file.py", "site/sub/file.py"])
        self.assertEqual(scanned["source_files"], seen)
        self.assertEqual(scanned["missing_legal_policies"], [])
        for entry in ("../other", "/outside", "site/../../other", "C:\\external", "."):
            with self.assertRaises(FolderScopeError):
                normalize_selected_folders(self.root, [entry])

    def test_unrelated_edits_do_not_trigger_worker(self):
        self.select("site")
        worker = AutopilotBackgroundWorker(self.root, watch_scope="all_files")
        first = worker._compute_quick_mtime_signature()
        (self.root / "site-other/file.py").write_text("sample = 1234")
        self.assertEqual(first, worker._compute_quick_mtime_signature())
        (self.root / "site/file.py").write_text("sample = 1234")
        self.assertNotEqual(first, worker._compute_quick_mtime_signature())

    def test_platform_snapshots_are_separate_and_do_not_supply_project_evidence(self):
        vendor = self.root / "site/policies/platforms/youtube_studio"
        vendor.mkdir(parents=True)
        for name in ("terms.md", "privacy-policy.html"):
            (vendor / name).write_text("OpenAI and commercial use. Attribution required. Unique sample phrase.")
        (self.root / "site-other/privacy.txt").write_text("Unselected")
        scan = scan_target_project(self.root, selected_folders=["site"])
        self.assertFalse(scan["has_privacy_policy"] or scan["has_terms_policy"])
        self.assertNotIn("openai", scan["detected_ai_sdks"])
        self.assertEqual(len(scan["policy_documents"]), 2)
        self.assertNotIn("Unique sample phrase", json.dumps(scan))
        for doc in scan["policy_documents"]:
            self.assertEqual(doc["provider"], "youtube_studio")
            self.assertEqual(doc["topics"], ["attribution", "commercial_use"])
        (self.root / "site/privacy.html").write_text(
            "<!-- OpenAI --> <script>personal data</script><p>Effective date 2026-12-20</p>")
        docs = scan_target_project(self.root, selected_folders=["site"])["policy_documents"]
        project = next(doc for doc in docs if not doc["provider"])
        self.assertFalse(project["ai_mentioned"] or project["data_mentioned"])
        self.assertEqual(project["topics"], ["effective_date"])

    def test_worker_compares_only_complete_snapshots_and_keeps_changes_in_scope(self):
        self.select("site")
        path = self.root / "site/terms-of-service.txt"
        path.write_text("First sample")
        worker = AutopilotBackgroundWorker(self.root)
        def inventory():
            worker.run_cycle()
            return AutopilotOrganizer.from_saved_state(self.root).cached_summary()["policy_inventory"]
        original = inventory()
        self.assertEqual(original["status"], "INITIAL")
        path.write_bytes(b"\xff")
        incomplete = inventory()
        self.assertEqual(incomplete["status"], "INCOMPLETE")
        self.assertEqual(incomplete["last_complete"], original["last_complete"])
        self.assertEqual(incomplete["changes"], [])
        path.write_text("Next sample")
        self.assertEqual(inventory()["changes"], [{"event": "updated", "path": "site/terms-of-service.txt"}])
        path.rename(self.root / "site/privacy-notice.md")
        self.assertEqual([item["event"] for item in inventory()["changes"]], ["added", "removed"])
        self.select("site-other")
        self.assertEqual(inventory()["status"], "INITIAL")

    def test_policy_edit_with_fixed_file_metadata(self):
        path = self.root / "site/terms.md"
        path.write_bytes(b"Alpha")
        info, lstat = path.lstat(), os.lstat

        def fixed(name, *args, **kwargs):
            if str(name) == str(path):
                return info
            return lstat(name, *args, **kwargs)

        with patch("os.lstat", side_effect=fixed), patch.object(Path, "lstat", autospec=True, side_effect=fixed):
            initial = compute_scope_mtime_digest(self.root, max_files=1)
            path.write_bytes(b"Bravo")
            changed = compute_scope_mtime_digest(self.root, max_files=1)
            self.assertNotEqual(initial, changed)
            self.assertEqual(changed, compute_scope_mtime_digest(self.root, max_files=1))

    def test_same_size_policy_edit_after_file_limit_and_unusable_documents(self):
        path = self.root / "site/terms.md"
        path.write_text("Alpha")
        before = path.stat()
        signature = compute_scope_mtime_digest(self.root, max_files=1)
        path.write_text("Bravo")
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.assertNotEqual(compute_scope_mtime_digest(self.root, max_files=1), signature)
        for data in (b"", b" \n", b"abc\x00xyz", b"x" * 1_048_577):
            path.write_bytes(data)
            scan = scan_target_project(self.root)
            self.assertEqual(scan["policy_unreadable"], ["site/terms.md"])
            self.assertFalse(scan["has_terms_policy"])

    def test_scope_change_rejects_old_summary_and_zip(self):
        self.select("site-other")
        old = AutopilotOrganizer.from_saved_state(self.root)
        old.build_full_audit_binder()
        self.select("site")
        new = AutopilotOrganizer(self.root)
        self.assertEqual(new.cached_summary()["status"], "WAITING_FOR_SCAN")
        with self.assertRaises(PermissionError):
            old.build_auditor_pack_zip_bytes()
        with patch("apps.autopilot.binder_organizer.EvidenceExporter", side_effect=AssertionError), \
             patch("apps.autopilot.binder_organizer.evaluate_project_publish_readiness", side_effect=AssertionError):
            data = new.build_auditor_pack_zip_bytes()
        with ZipFile(BytesIO(data)) as archive:
            body = b"".join(archive.read(name) for name in archive.namelist())
            self.assertNotIn(b"site/file.py", body)
            self.assertEqual(new.cached_summary()["scan_evidence"]["source_file_count"], 2)
            self.assertNotIn(b"site-other", body)
            evidence = json.loads(archive.read("MANIFEST_SHA256.json"))
            self.assertEqual(evidence["status"], "PARTIAL")
            self.assertIsNone(evidence["completion_percent"])
            self.assertEqual(evidence["staged_fixes"], [])
        self.select()
        with self.assertRaises(PermissionError):
            new.build_full_audit_binder()
        self.assertEqual(AutopilotOrganizer(self.root).cached_summary()["status"], "NO_FOLDERS")

    def test_invalid_saved_state_stays_restricted(self):
        self.select("site")
        state = self.root / ".nomos42_data/autopilot/autopilot_state.json"
        for data in ("{", "{}", "null", '{"watch_scope":"unknown"}'):
            state.write_text(data)
            settings = load_saved_autopilot_settings(self.root)
            self.assertEqual((settings["watch_scope"], settings["selected_folders"]), ("workspace_only", []))

    def test_running_worker_does_not_expand_when_state_disappears(self):
        self.select("site")
        worker = AutopilotBackgroundWorker(self.root, watch_scope="all_files")
        worker.run_cycle()
        previous = worker.last_successful_scan_epoch
        self.assertIsNotNone(previous)
        (self.root / ".nomos42_data/autopilot/autopilot_state.json").unlink()
        with patch("os.walk", side_effect=AssertionError):
            worker.run_cycle()
        self.assertEqual(worker.status_dict()["last_error"], "PermissionError")
        self.assertEqual(worker.last_successful_scan_epoch, previous)

    def test_worker_error_and_empty_selection_are_not_successes(self):
        self.select("site")
        worker = AutopilotBackgroundWorker(self.root)
        with patch.object(AutopilotOrganizer, "build_full_audit_binder", side_effect=OSError):
            worker.run_cycle()
        self.assertEqual(worker.status_dict()["last_error"], "OSError")
        self.assertGreater(worker.last_heartbeat_epoch, 0)
        self.assertIsNone(worker.last_successful_scan_epoch)
        worker.run_cycle()
        self.assertIsNotNone(worker.last_successful_scan_epoch)
        self.select()
        worker.run_cycle()
        self.assertIsNone(worker.last_successful_scan_epoch)
