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
            (directory / "file.py").write_text("sample = 1", encoding="utf-8")

    def select(self, *folders):
        persist_autopilot_state(self.root, {"watch_scope": "workspace_only",
            "onboarding_profile": {"selected_folders": list(folders)}})

    def test_empty_restricted_scope_never_walks_the_project(self):
        self.assertEqual(scan_target_project(self.root)["source_file_count"], 3)
        with patch("os.walk", side_effect=AssertionError("Unexpected project walk")):
            result = scan_target_project(self.root, selected_folders=[])
            compute_scope_mtime_digest(self.root, [], "workspace_only")
        self.assertEqual(result["source_files"], [])

    def test_saved_draft_accepts_the_scan_folder_limits(self):
        from apps.command_center.autopilot_detail_routes import validate_onboarding_draft
        from apps.autopilot.workspace_scope import MAX_SELECTED_FOLDERS, MAX_FOLDER_PATH_CHARS

        items = ["dir" + str(i) for i in range(MAX_SELECTED_FOLDERS)]
        items[0] = ("a" * 127 + "/") * 4
        self.assertEqual(len(items[0]), MAX_FOLDER_PATH_CHARS)
        folders = normalize_selected_folders(self.root, items)
        draft = {"selected_folders": folders}
        self.assertEqual(validate_onboarding_draft(draft), (draft, ""))
        for invalid in (folders + ["extra/"], [items[0][:-1] + "b/"]):
            self.assertEqual(validate_onboarding_draft({"selected_folders": invalid})[1], "INVALID_SELECTED_FOLDERS")
        with self.assertRaises(FolderScopeError):
            normalize_selected_folders(self.root, [items[0][:-1] + "b"])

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

    def test_monitor_ignores_the_same_generated_files_as_the_scan_before_the_limit(self):
        self.select("site")
        folder = self.root / "site"
        before = compute_scope_mtime_digest(self.root, ["site"], "workspace_only", 1)
        (folder / ".DS_Store").write_text("metadata", encoding="utf-8")
        (folder / "alpha.pyc").write_bytes(b"sample")
        for name in ("build", "dist", ".hidden"):
            (folder / name).mkdir()
            (folder / name / "privacy.md").write_text("Ignored generated document", encoding="utf-8")
        with patch("apps.autopilot.workspace_scope.read_policy_document", side_effect=AssertionError("outside scan")):
            self.assertEqual(before, compute_scope_mtime_digest(self.root, ["site"], "workspace_only", 1))

        def bounded(*args):
            return compute_scope_mtime_digest(*args, max_files=1)

        with patch("apps.autopilot.binder_organizer.compute_scope_mtime_digest", side_effect=bounded):
            worker = AutopilotBackgroundWorker(self.root)
            worker.run_cycle()
            (folder / "file.py").write_text("import anthropic", encoding="utf-8")
            worker.run_cycle()
            self.assertEqual(worker.status_dict()["last_error"], "")
            self.assertEqual(worker.status_dict()["metadata_limit"], 20_000)
            saved = AutopilotOrganizer.from_saved_state(self.root).cached_summary()
            self.assertEqual([row["id"] for row in saved["scan_evidence"]["project_checks"]], ["privacy", "terms"])

    def test_monitor_records_and_recovers_from_directory_read_errors_without_file_edits(self):
        self.select("site")
        empty = self.root / "site/empty"
        empty.mkdir()
        original = os.scandir
        worker = AutopilotBackgroundWorker(self.root)

        def unavailable(path):
            if str(path) == str(empty):
                raise PermissionError(13, "Unavailable", str(path))
            return original(path)

        def cycle():
            worker.run_cycle()
            self.assertEqual(worker.status_dict()["last_error"], "")
            saved = AutopilotOrganizer.from_saved_state(self.root).cached_summary()["scan_evidence"]
            return saved["result"], saved["unreadable_count"]

        self.assertEqual(cycle(), ("SELECTED_FOLDERS", 0))
        with patch("os.scandir", side_effect=unavailable):
            self.assertEqual(cycle(), ("INCOMPLETE", 1))
        self.assertEqual(cycle(), ("SELECTED_FOLDERS", 0))

    def test_unrelated_edits_do_not_trigger_worker(self):
        self.select("site")
        worker = AutopilotBackgroundWorker(self.root, watch_scope="all_files")
        first = worker._compute_quick_mtime_signature()
        (self.root / "site-other/file.py").write_text("sample = 1234", encoding="utf-8")
        self.assertEqual(first, worker._compute_quick_mtime_signature())
        (self.root / "site/file.py").write_text("sample = 1234", encoding="utf-8")
        self.assertNotEqual(first, worker._compute_quick_mtime_signature())

    def test_platform_snapshots_are_separate_and_do_not_supply_project_evidence(self):
        vendor = self.root / "site/policies/platforms/youtube_studio"
        vendor.mkdir(parents=True)
        for name in ("terms.md", "privacy-policy.html"):
            (vendor / name).write_text("OpenAI and commercial use. Attribution required. Unique sample phrase.", encoding="utf-8")
        (self.root / "site-other/privacy.txt").write_text("Unselected", encoding="utf-8")
        scan = scan_target_project(self.root, selected_folders=["site"])
        self.assertFalse(scan["has_privacy_policy"] or scan["has_terms_policy"])
        self.assertNotIn("openai", scan["detected_ai_sdks"])
        self.assertEqual(len(scan["policy_documents"]), 2)
        self.assertNotIn("Unique sample phrase", json.dumps(scan))
        for doc in scan["policy_documents"]:
            self.assertEqual(doc["provider"], "youtube_studio")
            self.assertEqual(doc["topics"], ["attribution", "commercial_use"])
        (self.root / "site/privacy.html").write_text(
            "<!-- OpenAI --> <script>personal data</script><p>Effective date 2026-12-20</p>", encoding="utf-8")
        docs = scan_target_project(self.root, selected_folders=["site"])["policy_documents"]
        project = next(doc for doc in docs if not doc["provider"])
        self.assertFalse(project["ai_mentioned"] or project["data_mentioned"])
        self.assertEqual(project["topics"], ["effective_date"])

    def test_worker_compares_only_complete_snapshots_and_keeps_changes_in_scope(self):
        self.select("site")
        path = self.root / "site/terms-of-service.txt"
        path.write_text("First sample", encoding="utf-8")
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
        path.write_text("Next sample", encoding="utf-8")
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
        path.write_text("Alpha", encoding="utf-8")
        before = path.stat()
        signature = compute_scope_mtime_digest(self.root, max_files=1)
        path.write_text("Bravo", encoding="utf-8")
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
            state.write_text(data, encoding="utf-8")
            settings = load_saved_autopilot_settings(self.root)
            self.assertEqual((settings["watch_scope"], settings["selected_folders"]), ("workspace_only", []))

    def test_active_worker_recovers_an_interrupted_rescan_or_missing_summary_once(self):
        self.select("site")
        worker = AutopilotBackgroundWorker(self.root)
        org = AutopilotOrganizer.from_saved_state(self.root)
        worker.run_cycle()
        worker.run_cycle()
        self.assertEqual(org.cached_summary()["status"], "PARTIAL")
        for failure in ("SCAN_ERROR", "WAITING_FOR_SCAN"):
            with self.subTest(failure=failure):
                if failure == "SCAN_ERROR":
                    with patch.object(AutopilotOrganizer, "_scan", side_effect=OSError("synthetic")):
                        with self.assertRaises(OSError):
                            org.build_full_audit_binder()
                else:
                    org.summary_path.unlink()
                self.assertEqual(org.cached_summary()["status"], failure)
                with patch.object(AutopilotOrganizer, "_scan", autospec=True, side_effect=AutopilotOrganizer._scan) as scans:
                    worker.run_cycle()
                    worker.run_cycle()
                    self.assertEqual(scans.call_count, 1)
                    self.assertEqual(scans.call_args.args[0].scope, org.scope)
                saved = org.cached_summary()
                self.assertEqual(saved["status"], "PARTIAL")
                self.assertEqual(saved["scan_evidence"]["source_file_count"], 2)
                self.assertFalse(worker.status_dict()["last_error"])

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
