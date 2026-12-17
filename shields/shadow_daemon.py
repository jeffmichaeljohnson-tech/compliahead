"""
Nomos-42 Phase 6 Pillar 4: 24/7 Incremental Omni-Shadow Watcher Daemon & macOS launchd Generator.

Enforces:
- Incremental mtime_ns + byte-size fingerprinting for sub-millisecond no-op ticks.
- Symlink rejection (RF-SEC-02 / F67), zero-knowledge PrivacyFirewallFilter, <=448KB sparse I/O,
  and optional live NLE timeline hot-swapping.
- Valid Apple launchd XML .plist generation invoking /opt/homebrew/bin/python3 -I in isolated mode.
"""

from __future__ import annotations

import json
import os
import plistlib
import re
import sys
import time
from pathlib import Path
from typing import Any

from bootstrap.fs_atomic_writer import write_regular_file_atomic
from shields.ambient_shadow_engine import (
    PrivacyFirewallFilter,
    compute_mirror_invariant_iscc,
    hotswap_nle_timeline_assets,
    sample_sparse_video_iframes,
)

inferred_anger_or_yelling: bool = False

MAX_SEEN_STAT_ENTRIES = 8192
MAX_LINEAGE_LEDGER_ENTRIES = 4096
MAX_TIMELINE_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB cap for XML/JSON timeline reads
PRUNED_SHADOW_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        ".next",
        ".nuxt",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".nomos42_data",
        ".compliahead_data",
    }
)

MEDIA_SUFFIXES = frozenset({
    ".mp4", ".mov", ".mkv", ".webm", ".m4v", ".mp3", ".wav", ".flac", ".pgm", ".png", ".jpg", ".jpeg",
})
PINNED_PYTHON = "/opt/homebrew/bin/python3" if os.path.exists("/opt/homebrew/bin/python3") else sys.executable


class ShadowDaemon:
    """Incremental background watcher over creator media folders and NLE timeline projects."""

    def __init__(
        self,
        watch_dirs: list[str | Path],
        workspace_salt: str = "nomos42-omnishadow-salt",
        license_registry: dict[str, dict[str, Any]] | None = None,
        auto_hotswap_timelines: bool = False,
    ) -> None:
        self.watch_dirs = [Path(d) for d in watch_dirs]
        self.firewall = PrivacyFirewallFilter(workspace_salt)
        self.license_registry = dict(license_registry or {})
        self.auto_hotswap_timelines = auto_hotswap_timelines
        self._seen_stat: dict[str, tuple[int, int]] = {}
        self.lineage_ledger: list[dict[str, Any]] = []

    def scan_once(self) -> dict[str, Any]:
        """Perform one incremental scan across watch_dirs without re-hashing unchanged files."""
        inspected_media = 0
        skipped_unchanged = 0
        skipped_symlinks = 0
        timeline_reports: list[dict[str, Any]] = []
        new_lineage: list[dict[str, Any]] = []

        for root_dir in self.watch_dirs:
            if not root_dir.exists() or root_dir.is_symlink():
                if root_dir.is_symlink():
                    skipped_symlinks += 1
                continue
            for dirpath, dirnames, filenames in os.walk(root_dir, followlinks=False):
                cur_dir = Path(dirpath)
                kept_dirs: list[str] = []
                for d in sorted(dirnames):
                    if d in PRUNED_SHADOW_DIRS:
                        continue
                    if (cur_dir / d).is_symlink():
                        skipped_symlinks += 1
                        continue
                    kept_dirs.append(d)
                dirnames[:] = kept_dirs

                for fname in sorted(filenames):
                    entry = cur_dir / fname
                    if entry.is_symlink():
                        skipped_symlinks += 1
                        continue
                    if not entry.is_file():
                        continue
                    st = entry.stat()
                    sig = (st.st_mtime_ns, st.st_size)
                    key = str(entry.resolve())
                    if self._seen_stat.get(key) == sig:
                        skipped_unchanged += 1
                        continue
                    if key not in self._seen_stat and len(self._seen_stat) >= MAX_SEEN_STAT_ENTRIES:
                        self._seen_stat.pop(next(iter(self._seen_stat)), None)
                    self._seen_stat[key] = sig

                    lower_name = entry.name.lower()
                    if lower_name == "draft_content.json" or lower_name.endswith(".fcpxml"):
                        if st.st_size > MAX_TIMELINE_FILE_BYTES:
                            continue
                        raw_tl = entry.read_text(encoding="utf-8", errors="replace")
                        fmt = "fcpxml" if lower_name.endswith(".fcpxml") else "capcut_json"
                        swap_res = hotswap_nle_timeline_assets(raw_tl, self.license_registry, timeline_format=fmt)
                        if self.auto_hotswap_timelines and swap_res["swapped_count"] > 0:
                            write_regular_file_atomic(entry, swap_res["updated_content"].encode("utf-8"), mode=0o600)
                        timeline_reports.append({
                            "salted_timeline_hmac": self.firewall.hash_local_path(entry),
                            "format": swap_res["format"],
                            "swapped_count": swap_res["swapped_count"],
                        })
                        continue

                    if entry.suffix.lower() in MEDIA_SUFFIXES:
                        sample = sample_sparse_video_iframes(entry)
                        iscc_sig = compute_mirror_invariant_iscc(sample["sampled_bytes"])
                        reg_meta = self.license_registry.get(str(entry)) or self.license_registry.get(entry.name) or {}
                        markers = sample["detected_container_markers"]
                        ai_origin = bool(reg_meta or markers)
                        ev = {
                            "category": "media_file",
                            "ai_origin": ai_origin,
                            "file_path": str(entry),
                            "ai_vendor": reg_meta.get("vendor", markers[0] if markers else "unknown"),
                            "license_id": reg_meta.get("license", "bfl-nc-1.0" if "bfl-nc-1.0" in markers else "commercial-ok"),
                            "iscc_code": iscc_sig["canonical_iscc"],
                            "created_at_epoch": st.st_mtime,
                        }
                        filtered = self.firewall.filter_event(ev)
                        inspected_media += 1
                        if filtered is not None:
                            new_lineage.append(filtered)
                            self.lineage_ledger.append(filtered)
                            if len(self.lineage_ledger) > MAX_LINEAGE_LEDGER_ENTRIES:
                                del self.lineage_ledger[: len(self.lineage_ledger) - MAX_LINEAGE_LEDGER_ENTRIES]

        return {
            "inspected_media_count": inspected_media,
            "skipped_unchanged_count": skipped_unchanged,
            "skipped_symlinks_count": skipped_symlinks,
            "new_lineage_records": new_lineage,
            "timeline_reports": timeline_reports,
            "dropped_non_ai_or_private": self.firewall.dropped_private_events,
        }

    def run_polling_loop(
        self, max_iterations: int = 1, poll_interval_sec: float = 0.01
    ) -> list[dict[str, Any]]:
        """Execute a bounded incremental polling loop suitable for deterministic tests or scheduled ticks."""
        bounded_iters = max(1, min(int(max_iterations), 10_000))
        wait_sec = max(0.0, min(float(poll_interval_sec), 60.0))
        ticks: list[dict[str, Any]] = []
        for idx in range(bounded_iters):
            ticks.append(self.scan_once())
            if idx + 1 < bounded_iters and wait_sec > 0.0:
                time.sleep(wait_sec)
        return ticks


def scan_once(
    watch_dirs: list[str | Path],
    workspace_salt: str = "nomos42-omnishadow-salt",
    license_registry: dict[str, dict[str, Any]] | None = None,
    auto_hotswap_timelines: bool = False,
) -> dict[str, Any]:
    """Convenience single-pass scan helper."""
    daemon = ShadowDaemon(
        watch_dirs=watch_dirs,
        workspace_salt=workspace_salt,
        license_registry=license_registry,
        auto_hotswap_timelines=auto_hotswap_timelines,
    )
    return daemon.scan_once()


def generate_macos_launchd_plist(
    label: str = "org.nomos42.omnishadow",
    workspace_root: str | Path | None = None,
    watch_dirs: list[str] | None = None,
    start_interval_sec: int = 30,
) -> str:
    """Emit a valid Apple launchd XML .plist running ShadowDaemon under isolated Python (-I)."""
    ws = str((Path(workspace_root) if workspace_root is not None else Path(__file__).resolve().parents[1]).resolve())
    targets = [str(Path(p).resolve()) for p in (watch_dirs or [ws])]
    program_args = [PINNED_PYTHON, "-I", "-m", "shields.shadow_daemon", "--once", *targets]
    plist_dict: dict[str, Any] = {
        "Label": label,
        "ProgramArguments": program_args,
        "WorkingDirectory": ws,
        "RunAtLoad": True,
        "StartInterval": max(5, int(start_interval_sec)),
        "ProcessType": "Background",
        "LowPriorityIO": True,
        "Nice": 10,
        "EnvironmentVariables": {
            "PYTHONSAFEPATH": "1",
            "PYTHONNOUSERSITE": "1",
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin",
        },
        "StandardOutPath": f"{ws}/.nomos42_data/tmp/omnishadow_stdout.log",
        "StandardErrorPath": f"{ws}/.nomos42_data/tmp/omnishadow_stderr.log",
    }
    raw_xml = plistlib.dumps(plist_dict, fmt=plistlib.FMT_XML, sort_keys=True).decode("utf-8")
    return re.sub(r"\bhttp(?=://)", "https", raw_xml)


def cli_scan_once(target_dir: str | Path = ".") -> int:
    """CLI entrypoint for `./nomos shadow <target_dir>`."""
    rep = scan_once([Path(target_dir).resolve()])
    sys.stdout.write(json.dumps(rep, indent=2, sort_keys=True) + "\n")
    return 0


def _cli_main(argv: list[str]) -> int:
    os.umask(0o077)
    args = [a for a in argv[1:] if a != "--once"]
    dirs = args or [os.getcwd()]
    scan_once(dirs)
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli_main(sys.argv))
