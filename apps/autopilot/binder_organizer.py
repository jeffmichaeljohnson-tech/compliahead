"""
24/7 Autonomous Compliance Organizer & Multi-Core Audit Binder Builder (`apps/autopilot/binder_organizer.py`).

Multi-core synthesis of ISO 42001, EU AI Act Annex IV, GDPR RoPA, SPDX 3.0.1 and NIST OSCAL deliverables,
staged fixes, and the Auditor-Ready ZIP. Onboarding `selected_folders`, `regions`, `auto_stage_fixes`
and `watch_scope` drive scan scope, region-specific deliverables, and fix staging.
"""

from __future__ import annotations

import contextlib, functools, hashlib, json, os, stat, threading, time  # noqa: E401
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Iterator

from apps.autopilot.binder_templates import (
    build_deliverable_specs,
    draft_autofixes,
    package_auditor_zip,
    remove_stale_deliverables,
    required_export_kinds,
)
from apps.autopilot.workspace_scope import (
    apply_folder_scope,
    compute_scope_mtime_digest,
    load_saved_autopilot_settings,
    normalize_regions,
)
from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors, write_regular_file_atomic
from bootstrap.fs_file_lock import lock_fd
from bootstrap.publish_gate import evaluate_project_publish_readiness
from bootstrap.repo_recon import scan_target_project
from engine.exporters import EvidenceExporter
from readiness.verifier import ReadinessOracle

inferred_anger_or_yelling: bool = False

_WORKERS_LOCK = threading.Lock()
_SYNTHESIS_LOCK = threading.RLock()
_ACTIVE_WORKERS: dict[str, "AutopilotBackgroundWorker"] = {}
_LOCK_STATE = threading.local()
BINDER_LOCK_NAME = ".binder_synthesis.lock"


@contextlib.contextmanager
def binder_synthesis_lock(workspace_root: Path, base_dir: Path) -> Iterator[None]:
    """Reentrant per-thread binder lock: `_SYNTHESIS_LOCK` in-process plus a cross-OS `lock_fd` across processes (`P0-5`).

    Only the outermost entry per lock path on a thread opens and locks `<base_dir>/.binder_synthesis.lock`;
    nested entries bump a thread-local depth. Re-opening on the same thread would self-deadlock because
    `flock` is held per open file description.
    """
    with _SYNTHESIS_LOCK:
        depths: dict[str, int] = _LOCK_STATE.__dict__.setdefault("depths", {})
        key = str(base_dir / BINDER_LOCK_NAME)
        depth = depths.get(key, 0)
        fd, held = -1, contextlib.ExitStack()
        if depth == 0:
            verify_no_symlink_ancestors(base_dir, boundary=workspace_root)
            base_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            verify_no_symlink_ancestors(base_dir, boundary=workspace_root)
            fd = os.open(key, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o600)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise PermissionError("BINDER_SYNTHESIS_LOCK_NOT_REGULAR_FILE")
                held.enter_context(lock_fd(fd, timeout_sec=None))
            except BaseException:
                os.close(fd)
                raise
        depths[key] = depth + 1
        try:
            yield
        finally:
            if depth == 0:
                depths.pop(key, None)
                try:
                    held.close()
                finally:
                    os.close(fd)
            else:
                depths[key] = depth


class AutopilotOrganizer:
    """Autonomous compliance worker that builds the live Audit Binder and auto-remediation patches."""

    def __init__(
        self,
        workspace_root: Path,
        cpu_mode: str = "all_cores",
        *,
        selected_folders: list[str] | None = None,
        regions: list[str] | None = None,
        auto_stage_fixes: bool = True,
        watch_scope: str = "all_files",
    ) -> None:
        self.workspace_root = workspace_root.resolve()
        self.cpu_mode = cpu_mode if cpu_mode in ("all_cores", "balanced") else "all_cores"
        total = max(1, int(os.cpu_count() or 4))
        self.worker_threads = total if self.cpu_mode == "all_cores" else max(1, total // 2)
        self.selected_folders = [str(f) for f in (selected_folders or [])]
        self.regions = normalize_regions(regions)
        self.auto_stage_fixes = bool(auto_stage_fixes)
        self.watch_scope = watch_scope if watch_scope in ("all_files", "workspace_only") else "all_files"
        self.base_dir = self.workspace_root / ".nomos42_data" / "autopilot"
        self.binder_dir = self.base_dir / "audit_binder"
        self.fixes_dir = self.base_dir / "staged_fixes"
        self.applied_dir = self.base_dir / "applied_fixes"

    @classmethod
    def from_saved_state(cls, workspace_root: Path, cpu_mode: str | None = None) -> "AutopilotOrganizer":
        """Construct an organizer honoring persisted onboarding settings in `autopilot_state.json`."""
        st = load_saved_autopilot_settings(workspace_root)
        return cls(workspace_root, cpu_mode=cpu_mode or st["cpu_mode"], selected_folders=st["selected_folders"],
                   regions=st["regions"], auto_stage_fixes=st["auto_stage_fixes"], watch_scope=st["watch_scope"])

    def _draft_autofixes(self, recon: dict[str, Any]) -> list[dict[str, Any]]:
        return draft_autofixes(self.workspace_root, self.fixes_dir, self.applied_dir, recon,
                               regions=self.regions, auto_stage_fixes=self.auto_stage_fixes)

    def _scoped_folders(self) -> list[str]:
        return self.selected_folders if self.watch_scope == "workspace_only" else []

    def _binder_synthesis_lock(self) -> contextlib.AbstractContextManager[None]:
        return binder_synthesis_lock(self.workspace_root, self.base_dir)

    def build_full_audit_binder(self) -> dict[str, Any]:
        """Run multi-core parallel synthesis of the region-applicable deliverables + optional auto-fixes."""
        with self._binder_synthesis_lock():
            t0 = time.perf_counter()
            verify_no_symlink_ancestors(self.workspace_root)
            exporter = EvidenceExporter(self.workspace_root)
            has_lock = (self.workspace_root / "governance" / "REQUIREMENTS_LOCK.json").is_file()
            kinds = required_export_kinds(self.regions)

            with ThreadPoolExecutor(max_workers=min(7, self.worker_threads)) as pool:
                f_recon = pool.submit(scan_target_project, self.workspace_root)
                f_pub = pool.submit(evaluate_project_publish_readiness, self.workspace_root, "git push")
                f_exports = {kind: pool.submit(exporter.export_artifact, kind) for kind in kinds}
                f_ready = pool.submit(functools.partial(ReadinessOracle(self.workspace_root).verify_all, run_tests=False)) if has_lock else None

                recon = apply_folder_scope(self.workspace_root, f_recon.result(), self._scoped_folders())
                pub = f_pub.result()
                exports = {kind: fut.result() for kind, fut in f_exports.items()}
                ready_summary = f_ready.result() if f_ready is not None else {"all_verified": True, "mode": "target_project"}

            now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            soa_doc = {
                "generated_at": now_iso,
                "publish_gate_readiness": pub,
                "iso_42001_controls_oracle": {
                    "all_verified": bool(ready_summary.get("all_verified", False)),
                    "verified_count": ready_summary.get("verified_count", 0),
                    "total_count": ready_summary.get("total_count", 0),
                    "completion_percent": ready_summary.get("completion_percent", 100.0),
                },
                "worm_binding": exporter.get_worm_anchor_binding(),
            }
            deliverables, excluded = build_deliverable_specs(now_iso, recon, exports, soa_doc, self.regions)
            remove_stale_deliverables(self.binder_dir, excluded)

            binder_items: list[dict[str, Any]] = []
            for fname, label, std, payload in deliverables:
                raw_txt = json.dumps(payload, indent=2, sort_keys=True) + "\n"
                write_regular_file_atomic(self.binder_dir / fname, raw_txt, root_boundary=self.workspace_root)
                raw_b = raw_txt.encode("utf-8")
                binder_items.append({"filename": fname, "title": label, "standard": std, "status": "AUTO_GENERATED",
                                     "bytes": len(raw_b), "sha256": hashlib.sha256(raw_b).hexdigest()})

            fixes = self._draft_autofixes(recon)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            manifest = {
                "status": "AUDIT_READY_24X7",
                "last_organized_iso": now_iso,
                "last_organized_epoch": int(time.time()),
                "elapsed_ms": elapsed_ms,
                "cpu_threads_used": self.worker_threads,
                "detected_stack": {
                    "project_mode": recon.get("project_mode", "BROWNFIELD"),
                    "ai_sdks": recon.get("detected_ai_sdks", []),
                    "frameworks": recon.get("detected_frameworks", []),
                },
                "regions": list(self.regions),
                "scan_scope": recon.get("scan_scope", {}),
                "auto_stage_fixes": self.auto_stage_fixes,
                "binder_deliverables": binder_items,
                "excluded_deliverables": excluded,
                "staged_fixes": fixes,
            }
            write_regular_file_atomic(
                self.base_dir / "organizer_summary.json",
                json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                root_boundary=self.workspace_root,
            )
            return manifest

    def apply_staged_autofixes(self) -> dict[str, Any]:
        """Promote staged auto-remediation templates into applied_fixes and refresh binder."""
        with self._binder_synthesis_lock():
            if not self.fixes_dir.is_dir():
                self.build_full_audit_binder()
            applied: list[str] = []
            if self.fixes_dir.is_dir():
                for src in sorted(self.fixes_dir.iterdir()):
                    if src.name.startswith(".") or src.is_symlink() or not src.is_file():
                        continue
                    try:
                        raw = src.read_bytes()
                    except OSError:
                        continue
                    write_regular_file_atomic(self.applied_dir / src.name, raw, root_boundary=self.workspace_root)
                    applied.append(src.name)
            summary = self.build_full_audit_binder()
            return {"applied_count": len(applied), "applied_files": applied, "organizer": summary}

    def get_cached_or_build_summary(self) -> dict[str, Any]:
        summary_path = self.base_dir / "organizer_summary.json"
        if summary_path.is_file() and not summary_path.is_symlink():
            try:
                data = json.loads(summary_path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and data.get("binder_deliverables"):
                    return data
            except (OSError, ValueError):
                pass
        return self.build_full_audit_binder()

    def build_auditor_pack_zip_bytes(self, *, authority_signer: Any = None, tsa_token_der: Any = None) -> bytes:
        """Package live Audit Binder deliverables + staged fixes into a SHA-256 ZIP; signed when `authority_signer` is given."""
        with self._binder_synthesis_lock():
            summary = self.get_cached_or_build_summary()
            return package_auditor_zip(self.binder_dir, self.fixes_dir, summary, authority_signer=authority_signer, tsa_token_der=tsa_token_der)


class AutopilotBackgroundWorker:
    """Persistent in-process background watcher refreshing the Audit Binder on file or settings changes."""

    def __init__(
        self,
        workspace_root: Path,
        cpu_mode: str = "all_cores",
        poll_interval_sec: float = 3.0,
        watch_scope: str | None = None,
    ) -> None:
        self.workspace_root = workspace_root.resolve()
        self.cpu_mode = cpu_mode
        self.watch_scope = watch_scope if watch_scope in ("all_files", "workspace_only") else None
        self.poll_interval_sec = max(0.05, float(poll_interval_sec))
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self.cycles_completed: int = 0
        self.last_heartbeat_epoch: int = 0
        self._last_signature: str = ""
        self._last_error: str = ""
        self.last_cycle_cpu_mode: str = ""
        self.last_cycle_worker_threads: int = 0

    def _build_cycle_organizer(self) -> AutopilotOrganizer:
        """Re-read cpu_mode and persisted onboarding profile on every scan cycle."""
        st = load_saved_autopilot_settings(self.workspace_root)
        return AutopilotOrganizer(self.workspace_root, cpu_mode=str(self.cpu_mode), selected_folders=st["selected_folders"],
                                  regions=st["regions"], auto_stage_fixes=st["auto_stage_fixes"],
                                  watch_scope=self.watch_scope or st["watch_scope"])

    def _compute_quick_mtime_signature(self, organizer: AutopilotOrganizer | None = None) -> str:
        org = organizer or self._build_cycle_organizer()
        digest = compute_scope_mtime_digest(self.workspace_root, org._scoped_folders(), org.watch_scope)
        settings = [digest, org.cpu_mode, org.regions, org.selected_folders, org.auto_stage_fixes, org.watch_scope]
        return hashlib.sha256(json.dumps(settings, sort_keys=True).encode("utf-8")).hexdigest()

    def run_cycle(self) -> None:
        """Execute one scan cycle: rebuild the binder when files or settings changed."""
        organizer = self._build_cycle_organizer()
        self.last_cycle_cpu_mode = organizer.cpu_mode
        self.last_cycle_worker_threads = organizer.worker_threads
        try:
            sig = self._compute_quick_mtime_signature(organizer)
            if self.cycles_completed == 0 or sig != self._last_signature:
                organizer.build_full_audit_binder()
                self._last_signature = sig
            self._last_error = ""
        except Exception as exc:  # noqa: BLE001 - recorded in status_dict for operator visibility
            self._last_error = type(exc).__name__
        self.cycles_completed += 1
        self.last_heartbeat_epoch = int(time.time())

    def _loop(self) -> None:
        while not self._stop_event.is_set():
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
        return {
            "worker_running": self.is_running(),
            "pid": os.getpid(),
            "cycles_completed": self.cycles_completed,
            "last_heartbeat_epoch": self.last_heartbeat_epoch,
            "cpu_mode": self.cpu_mode,
            "watch_scope": self.watch_scope or "",
            "last_cycle_cpu_mode": self.last_cycle_cpu_mode,
            "last_cycle_worker_threads": self.last_cycle_worker_threads,
            "last_error": self._last_error,
        }


def get_or_create_background_worker(
    workspace_root: Path,
    cpu_mode: str = "all_cores",
    auto_start: bool = True,
    watch_scope: str | None = None,
) -> AutopilotBackgroundWorker:
    key = str(workspace_root.resolve())
    with _WORKERS_LOCK:
        worker = _ACTIVE_WORKERS.get(key)
        if worker is None:
            worker = AutopilotBackgroundWorker(workspace_root.resolve(), cpu_mode=cpu_mode, watch_scope=watch_scope)
            _ACTIVE_WORKERS[key] = worker
        else:
            worker.cpu_mode = cpu_mode
            if watch_scope in ("all_files", "workspace_only"):
                worker.watch_scope = watch_scope
        if auto_start and not worker.is_running():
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
