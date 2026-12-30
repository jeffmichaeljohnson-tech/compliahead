"""Check saved CPU settings against real scan tasks and worker cycles."""
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot import binder_organizer as binder
from apps.autopilot.background_status import current_scope
from apps.autopilot.os_service import persist_autopilot_state


class ScanCpuModeTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        (self.root / "notes.py").write_text("x = 1\n", encoding="utf-8")

    def save(self, mode):
        persist_autopilot_state(self.root, {"cpu_mode": mode, "watch_scope": "all_files", "installed": True})

    def test_bound_worker_follows_settings_and_preserves_scope_across_restart(self):
        self.save("balanced")
        scope = current_scope(self.root)

        def launch():
            worker = binder.AutopilotBackgroundWorker(self.root, cpu_mode="balanced")
            worker.external_scope = scope
            return worker

        worker = launch()
        for mode, restart in (("balanced", False), ("all_cores", False), ("all_cores", True), ("balanced", False)):
            self.save(mode)
            if restart:
                worker = launch()
            worker.run_cycle()
            state = worker.status_dict()
            self.assertFalse(state["last_error"])
            self.assertEqual(state["last_cycle_cpu_mode"], mode)
            summary = binder.AutopilotOrganizer.from_saved_state(self.root).cached_summary()
            self.assertEqual(summary["cpu_mode"], mode)
            self.assertEqual(state["last_cycle_worker_threads"], summary["cpu_threads_used"])
        persist_autopilot_state(self.root, {"watch_scope": "workspace_only", "cpu_mode": "all_cores"})
        with self.assertRaisesRegex(PermissionError, "BACKGROUND_SCOPE_CHANGED"):
            worker._build_cycle_organizer()

    def test_explicit_standalone_override_is_preserved(self):
        self.save("balanced")
        worker = binder.AutopilotBackgroundWorker(self.root, cpu_mode="all_cores")
        self.assertEqual(worker._build_cycle_organizer().cpu_mode, "all_cores")

    def test_full_project_checks_run_sequentially_or_overlap_as_selected(self):
        for mode, expected in (("balanced", 1), ("all_cores", 2)):
            rendezvous = threading.Barrier(expected, timeout=5)
            seen = []

            def observe(fn):
                def check(*args, **kwargs):
                    seen.append(threading.get_ident())
                    rendezvous.wait()
                    return fn(*args, **kwargs)
                return check

            with patch("os.cpu_count", return_value=10), \
                    patch.object(binder, "scan_target_project", observe(binder.scan_target_project)), \
                    patch.object(binder, "evaluate_project_publish_readiness", observe(binder.evaluate_project_publish_readiness)):
                report = binder.AutopilotOrganizer(self.root, cpu_mode=mode).build_full_audit_binder()
            self.assertEqual(len(seen), 2)
            self.assertEqual(len(set(seen)), expected)
            self.assertEqual(report["cpu_threads_used"], expected)
            self.assertEqual(report["cpu_thread_budget"], 5 if mode == "balanced" else 10)
