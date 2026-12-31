"""Scope-aware scan workers and evidence generation."""
from __future__ import annotations

import contextlib, hashlib, json, os, threading, time  # noqa: E401
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Iterator

from apps.autopilot.project_evidence import FORMAT, project_reports, requirement_counts
from apps.autopilot.background_status import WorkerScan, observed, scope_id
from apps.autopilot.live_monitor import tick as monitor_tick
from apps.autopilot.binder_templates import (
    build_deliverable_specs, checked_files, report_problem, draft_autofixes, package_auditor_zip, remove_stale_deliverables,
)
from apps.autopilot.draft_updates import build_binder_manifest
from apps.autopilot.workspace_scope import (
    DEFAULT_MAX_DIGEST_FILES, cached_scan, check_grant, check_scan_folders, require_exportable, scan_attempt, scan_evidence, compute_scope_mtime_digest, read_matching_summary, scan_limited_scope, worker_settings,
    load_saved_autopilot_settings, normalize_selected_folders, normalize_regions,
)
from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors, write_regular_file_atomic
from bootstrap.fs_file_lock import exclusive_file_lock
from bootstrap.local_metadata import local_state_directory
from bootstrap.publish_gate import evaluate_project_publish_readiness
from bootstrap.runtime_status import worker_state
from bootstrap.repo_recon import scan_target_project
from bootstrap.scan_findings import project_review, review_inventory
from bootstrap.policy_review import observe_cycle, policy_inventory, watch_signature
from engine.exporters import EvidenceExporter
from readiness.verifier import ReadinessOracle

inferred_anger_or_yelling: bool = False

_WORKERS_LOCK = threading.Lock()
_SYNTHESIS_LOCK = threading.RLock()
_ACTIVE_WORKERS: dict[str, "AutopilotBackgroundWorker"] = {}
_LOCK_STATE = threading.local()
BINDER_LOCK_NAME = ".binder_synthesis.lock"

@contextlib.contextmanager
def binder_synthesis_lock(workspace_root: Path, base_dir: Path, *, timeout_sec: float | None = 30.0) -> Iterator[None]:
    """Only the outermost call per thread opens and locks the file descriptor."""
    with _SYNTHESIS_LOCK, contextlib.ExitStack() as held:
        depths: dict[str, int] = _LOCK_STATE.__dict__.setdefault("depths", {})
        lock_file = base_dir / BINDER_LOCK_NAME
        key = str(lock_file)
        depth = depths.get(key, 0)
        if depth == 0:
            held.enter_context(local_state_directory(workspace_root, lock_file))
            held.enter_context(exclusive_file_lock(lock_file, timeout_sec=timeout_sec))
        depths[key] = depth + 1
        try:
            yield
        finally:
            if depth == 0:
                depths.pop(key, None)
            else:
                depths[key] = depth


class AutopilotOrganizer:
    """Autonomous compliance worker that builds the live Audit Binder and auto-remediation patches."""

    def __init__(
        self, workspace_root: Path, cpu_mode: str = "all_cores", *,
        selected_folders: list[str] | None = None,
        regions: list[str] | None = None,
        auto_stage_fixes: bool = True,
        watch_scope: str | None = None,
    ) -> None:
        self.workspace_root = workspace_root.resolve()
        self.cpu_mode = cpu_mode if cpu_mode in ("all_cores", "balanced") else "all_cores"
        total = max(1, int(os.cpu_count() or 4))
        self.worker_threads = total if self.cpu_mode == "all_cores" else max(1, total // 2)
        if watch_scope is None:
            saved = load_saved_autopilot_settings(self.workspace_root)
            watch_scope = "workspace_only" if selected_folders is not None else saved["watch_scope"]
            if selected_folders is None:
                selected_folders = saved["selected_folders"]
        self.selected_folders = normalize_selected_folders(self.workspace_root, selected_folders) if watch_scope == "workspace_only" else []
        self.regions = normalize_regions(regions)
        self.auto_stage_fixes = bool(auto_stage_fixes)
        if watch_scope not in ("all_files", "workspace_only"):
            raise ValueError("INVALID_WATCH_SCOPE")
        self.watch_scope = watch_scope
        self.base_dir = self.workspace_root / ".nomos42_data" / "autopilot"
        self.scope = {"mode": self.watch_scope, "selected_folders": self.selected_folders}
        signature = json.dumps([FORMAT, str(self.workspace_root), self.scope, self.regions, self.auto_stage_fixes], sort_keys=True)
        self.cache_key = hashlib.sha256(signature.encode()).hexdigest()
        output = self.base_dir if watch_scope == "all_files" else self.base_dir / "scoped" / self.cache_key
        self.binder_dir = output / "audit_binder"
        self.fixes_dir = output / "staged_fixes"
        self.applied_dir = output / "applied_fixes"
        self.summary_path = output / "organizer_summary.json"
        self.scan_folder_stamp = None

    @classmethod
    def from_saved_state(cls, workspace_root: Path, cpu_mode: str | None = None) -> "AutopilotOrganizer":
        """Construct an organizer honoring persisted onboarding settings in `autopilot_state.json`."""
        st = load_saved_autopilot_settings(workspace_root)
        return cls(workspace_root, cpu_mode=cpu_mode or st["cpu_mode"], selected_folders=st["selected_folders"],
                   regions=st["regions"], auto_stage_fixes=st["auto_stage_fixes"], watch_scope=st["watch_scope"])

    def _empty(self, status: str) -> dict[str, Any]:
        return {"status": status, "scan_scope": self.scope, "binder_deliverables": [],
                "staged_fixes": [], "total_count": 0, "completion_percent": None}

    def _scan(self) -> tuple[dict, dict, dict, dict, int]:
        if self.watch_scope == "workspace_only":
            recon, pub, _, ready, binding = scan_limited_scope(self.workspace_root, self.scope)
            return recon, pub, ready, binding, 1
        exporter = EvidenceExporter(self.workspace_root)
        has_lock = (self.workspace_root / "governance" / "REQUIREMENTS_LOCK.json").is_file()
        # Count threads that execute checks, independent of the configured CPU budget.
        def run(check, *args, **kwargs):
            return threading.get_ident(), check(*args, **kwargs)

        limit = 1 if self.cpu_mode == "balanced" else min(3, self.worker_threads)
        with ThreadPoolExecutor(max_workers=limit) as pool:
            jobs = [pool.submit(run, scan_target_project, self.workspace_root),
                    pool.submit(run, evaluate_project_publish_readiness, self.workspace_root, "git push")]
            if has_lock:
                jobs.append(pool.submit(run, ReadinessOracle(self.workspace_root).verify_all, run_tests=False))
            results = [job.result() for job in jobs]
        used = len({thread_id for thread_id, _ in results})
        ready = results[2][1] if has_lock else {"mode": "target_project"}
        return results[0][1], results[1][1], ready, exporter.get_worm_anchor_binding(), used

    def _binder_synthesis_lock(self) -> contextlib.AbstractContextManager[None]:
        return binder_synthesis_lock(self.workspace_root, self.base_dir)

    def build_full_audit_binder(self, *, prepare=None) -> dict[str, Any]:
        """Run multi-core parallel synthesis of the region-applicable deliverables + optional auto-fixes."""
        with self._binder_synthesis_lock():
            t0 = time.perf_counter()
            verify_no_symlink_ancestors(self.workspace_root)
            check_grant(self.workspace_root, self.scope)
            if self.watch_scope == "workspace_only" and not self.selected_folders:
                return self._empty("NO_FOLDERS")
            with scan_attempt(self.workspace_root, self.summary_path, self.selected_folders) as stamp:
                if prepare:
                    prepare()
                self.scan_folder_stamp = stamp
                return self._assemble_binder(t0, stamp)

    def _assemble_binder(self, t0: float, stamp: str | None) -> dict[str, Any]:
        recon, pub, ready_summary, binding, used = self._scan()
        check_scan_folders(self.workspace_root, self.selected_folders)
        check_grant(self.workspace_root, self.scope)
        observe_cycle(self.workspace_root, self.scope, recon)
        total, verified = requirement_counts(ready_summary)
        percent = round(verified * 100 / total, 2) if total else None
        limited = self.watch_scope == "workspace_only"
        checks, locations = project_review(recon, limited)
        review_inventory(recon)
        evidence = scan_evidence(recon, limited, total, verified, checks)
        scan_epoch = int(time.time())
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(scan_epoch))
        exports, soa_doc = project_reports(now_iso, recon, self.scope, evidence, pub, ready_summary, binding)
        deliverables, excluded = build_deliverable_specs(exports, soa_doc, self.regions)
        remove_stale_deliverables(self.binder_dir, excluded)

        binder_items: list[dict[str, Any]] = []
        for fname, label, std, payload in deliverables:
            raw_txt = json.dumps(payload, indent=2, sort_keys=True) + "\n"
            write_regular_file_atomic(self.binder_dir / fname, raw_txt, root_boundary=self.workspace_root)
            raw_b = raw_txt.encode("utf-8")
            binder_items.append({"filename": fname, "title": label, "standard": std,
                                 "status": "PARTIAL" if limited else "AUTO_GENERATED",
                                 "bytes": len(raw_b), "sha256": hashlib.sha256(raw_b).hexdigest()})

        fixes = [] if limited else draft_autofixes(self.workspace_root, self.fixes_dir, self.applied_dir, recon,
                                                   regions=self.regions, auto_stage_fixes=self.auto_stage_fixes)
        inventory = policy_inventory(recon, read_matching_summary(self.workspace_root, self.summary_path, self.cache_key) or {})
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        manifest = build_binder_manifest(
            cache_key=self.cache_key, inventory=inventory, pub=pub, evidence=evidence, total=total, percent=percent,
            now_iso=now_iso, elapsed_ms=elapsed_ms, worker_threads=used, recon=recon,
            regions=self.regions, scope=self.scope, limited=limited, auto_stage_fixes=self.auto_stage_fixes,
            binder_items=binder_items, excluded=excluded, fixes=fixes, local_review_sources=locations,
            report_format=FORMAT, scan_epoch=scan_epoch,
            local_history_only=limited or load_saved_autopilot_settings(self.workspace_root)["configured"],
        )
        manifest.update(cpu_mode=self.cpu_mode, cpu_thread_budget=self.worker_threads)
        local_summary = {**manifest, "_folder_stamp": stamp}
        write_regular_file_atomic(self.summary_path, json.dumps(local_summary, indent=2, sort_keys=True) + "\n",
                                  root_boundary=self.workspace_root)
        return manifest

    def apply_staged_autofixes(self) -> dict[str, Any]:
        """Explicit automation can request an initial build before applying drafts."""
        with self._binder_synthesis_lock():
            self.get_cached_or_build_summary()
            return self.apply_current_drafts()

    def apply_current_drafts(self) -> dict[str, Any]:
        """Studio can save copies only from a completed scan."""
        with self._binder_synthesis_lock():
            current = self.cached_summary()
            require_exportable(current)
            if self.watch_scope == "workspace_only":
                return {"applied_count": 0, "applied_files": [], "organizer": current}
            copies = dict(checked_files(self.fixes_dir, current.get("staged_fixes"), 16))
            for name, raw in copies.items():
                write_regular_file_atomic(self.applied_dir / name, raw, root_boundary=self.workspace_root)
            summary = self.build_full_audit_binder()
            return {"applied_count": len(copies), "applied_files": sorted(copies), "organizer": summary}

    def cached_summary(self) -> dict[str, Any]:
        """Read only a matching summary. Polling must never start a scan."""
        summary = cached_scan(self)
        if summary.get("binder_deliverables") and summary.get("report_format") != FORMAT:
            return self._empty("WAITING_FOR_SCAN")
        if summary.get("binder_deliverables") and (problem := report_problem(self.binder_dir, summary, self.regions)):
            return {**self._empty("SCAN_ERROR"), **problem}
        if summary.get("binder_deliverables") and load_saved_autopilot_settings(self.workspace_root)["configured"]:
            summary["local_history_only"] = True
        return summary

    def get_cached_or_build_summary(self) -> dict[str, Any]:
        cached = self.cached_summary()
        return self.build_full_audit_binder() if cached["status"] == "WAITING_FOR_SCAN" else cached

    def build_auditor_pack_zip_bytes(self, *, authority_signer: Any = None, tsa_token_der: Any = None) -> bytes:
        """Package live Audit Binder deliverables + staged fixes into a SHA-256 ZIP; signed when `authority_signer` is given."""
        with self._binder_synthesis_lock():
            summary = self.get_cached_or_build_summary()
            require_exportable(summary)
            return package_auditor_zip(self.binder_dir, self.fixes_dir, summary, authority_signer=authority_signer, tsa_token_der=tsa_token_der)


class AutopilotBackgroundWorker:
    """Persistent in-process background watcher refreshing the Audit Binder on file or settings changes."""

    def __init__(self, workspace_root: Path, cpu_mode: str = "all_cores",
                 poll_interval_sec: float = 3.0, watch_scope: str | None = None) -> None:
        self.workspace_root = workspace_root.resolve()
        self.cpu_mode = cpu_mode
        self.watch_scope = watch_scope if watch_scope in ("all_files", "workspace_only") else None
        self.poll_interval_sec = max(0.05, float(poll_interval_sec))
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self.cycles_completed: int = 0
        self.last_heartbeat_epoch: int = 0
        self._scan_record = WorkerScan()
        self._last_signature: str = ""
        self.external_scope = None
        self._configured = load_saved_autopilot_settings(self.workspace_root)["configured"]
        self._last_error: str = ""
        self.last_cycle_cpu_mode: str = ""
        self.last_cycle_worker_threads: int = 0

    @property
    def last_successful_scan_epoch(self) -> int | None:
        return self._scan_record.epoch

    def _build_cycle_organizer(self) -> AutopilotOrganizer:
        st = worker_settings(self.workspace_root, self.watch_scope, self._configured)
        if self.external_scope and self.external_scope != scope_id(self.workspace_root, st["watch_scope"], st["selected_folders"]):
            raise PermissionError("BACKGROUND_SCOPE_CHANGED")
        # The sign-in command may predate a Studio change. Keep explicit standalone CLI overrides.
        if self.external_scope:
            self.cpu_mode = st["cpu_mode"]
        self._configured = st["configured"]
        return AutopilotOrganizer(self.workspace_root, cpu_mode=str(self.cpu_mode), selected_folders=st["selected_folders"],
                                  regions=st["regions"], auto_stage_fixes=st["auto_stage_fixes"],
                                  watch_scope=st["watch_scope"])

    def _compute_quick_mtime_signature(self, organizer: AutopilotOrganizer | None = None) -> str:
        org = organizer or self._build_cycle_organizer()
        digest = compute_scope_mtime_digest(self.workspace_root, org.selected_folders, org.watch_scope)
        settings = [digest, org.cpu_mode, org.regions, org.selected_folders, org.auto_stage_fixes, org.watch_scope,
                    watch_signature(self.workspace_root, org.scope)]
        return hashlib.sha256(json.dumps(settings, sort_keys=True).encode("utf-8")).hexdigest()

    def run_cycle(self) -> None:
        try:
            self._build_cycle_organizer()
            monitor_tick(self.workspace_root)
            with binder_synthesis_lock(self.workspace_root, self.workspace_root / ".nomos42_data" / "autopilot"):
                organizer = self._build_cycle_organizer()
                self.last_cycle_cpu_mode = organizer.cpu_mode
                sig = self._compute_quick_mtime_signature(organizer)
                # A manual attempt can leave a pending marker without changing any input.
                if (self._last_error or sig != self._last_signature or
                        organizer.cached_summary()["status"] in ("WAITING_FOR_SCAN", "SCAN_ERROR", "FOLDER_UNAVAILABLE")):
                    summary = organizer.build_full_audit_binder()
                    self.last_cycle_worker_threads = summary.get("cpu_threads_used", 0)
                    self._scan_record = WorkerScan.capture(organizer, summary.get("last_organized_epoch"))
                    self._last_signature = sig
            self._last_error = ""
        except Exception as exc:  # noqa: BLE001 - recorded in status_dict for operator visibility
            self._last_error = type(exc).__name__
        self.cycles_completed += 1
        self.last_heartbeat_epoch = int(time.time())

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            if self.external_scope is not None or observed(self.workspace_root) not in ("running", "starting", "waiting"):
                self.run_cycle()
            self._stop_event.wait(self.poll_interval_sec)

    def start_worker(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop, name="compliahead-autopilot-24x7", daemon=True)
        self._thread.start()

    def terminate_worker(self) -> None:
        """Cleanly signal background organizer worker to stop."""
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def is_running(self) -> bool:
        return bool(self._thread is not None and self._thread.is_alive() and not self._stop_event.is_set())

    def status_dict(self) -> dict[str, Any]:
        record = self._scan_record
        status = {
            "worker_running": self.is_running(), "cycle_scope": record.scope, "pid": os.getpid(),
            "cycles_completed": self.cycles_completed, "last_heartbeat_epoch": self.last_heartbeat_epoch,
            "last_successful_scan_epoch": record.current_epoch(self.workspace_root),
            "cpu_mode": self.cpu_mode, "watch_scope": record.mode or self.watch_scope or "",
            "last_cycle_cpu_mode": self.last_cycle_cpu_mode, "last_cycle_worker_threads": self.last_cycle_worker_threads,
            "last_error": self._last_error, "metadata_limit": DEFAULT_MAX_DIGEST_FILES,
        }
        return {**status, "activity": worker_state(status, int(time.time()))}


def background_worker_status(workspace_root: Path) -> dict[str, Any]:
    """Do not create, start or reconfigure a worker just to display status."""
    with _WORKERS_LOCK:
        worker = _ACTIVE_WORKERS.get(str(workspace_root.resolve()))
    if worker is not None:
        return worker.status_dict()
    return {"worker_running": False, "cycles_completed": 0, "last_heartbeat_epoch": 0,
            "last_successful_scan_epoch": None, "last_error": "", "metadata_limit": DEFAULT_MAX_DIGEST_FILES}


def get_or_create_background_worker(
    workspace_root: Path, cpu_mode: str = "all_cores", auto_start: bool = True,
    watch_scope: str | None = None, *, external_scope: str | None = None,
) -> AutopilotBackgroundWorker:
    key = str(workspace_root.resolve())
    with _WORKERS_LOCK:
        worker = _ACTIVE_WORKERS.get(key)
        if worker is None:
            env_poll = os.environ.get("COMPLIAHEAD_AUTOPILOT_POLL_SECONDS", "").strip()
            worker = AutopilotBackgroundWorker(workspace_root.resolve(), cpu_mode=cpu_mode, poll_interval_sec=max(0.25, min(60.0, float(env_poll))) if env_poll else 3.0, watch_scope=watch_scope)
            _ACTIVE_WORKERS[key] = worker
        else:
            worker.cpu_mode = cpu_mode
            if watch_scope in ("all_files", "workspace_only"):
                worker.watch_scope = watch_scope
        if auto_start and not worker.is_running():
            worker.external_scope = external_scope
            worker.start_worker()
        return worker

def deregister_background_worker(workspace_root: Path) -> bool:
    """Terminate and evict a workspace's background worker from the registry."""
    key = str(workspace_root.resolve())
    with _WORKERS_LOCK:
        worker = _ACTIVE_WORKERS.pop(key, None)
    if worker is not None:
        worker.terminate_worker()
        return True
    return False
