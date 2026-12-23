#!/usr/bin/env python3
"""
CompliAhead Tauri Standalone Runtime Stager (`scripts/stage_tauri_runtime.py`).

Copies the clean `.mcpb` runtime file set (`collect_clean_runtime_files` + `sanitize_bundled_payload`) into
`<stage_dir>/compliahead_runtime/` as regular files only, verifies the two files the desktop shell's
`validate_candidate_root` requires, verifies no private charter or `.nomos42_data` path was staged, and writes
`<stage_dir>/tauri.bundle.overlay.json` for `cargo tauri build --config <overlay>` (`bundle.resources` maps the staged
directory to `compliahead_runtime/` inside the bundle, e.g. `Contents/Resources/compliahead_runtime` on macOS).
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors  # noqa: E402
from scripts.build_mcpb_bundle import BUNDLE_INCLUDE_PATHS, EXCLUDED_BASENAMES, collect_clean_runtime_files, sanitize_bundled_payload  # noqa: E402

inferred_anger_or_yelling: bool = False

RUNTIME_DIR_NAME = "compliahead_runtime"
OVERLAY_NAME = "tauri.bundle.overlay.json"
# macos-app, readiness-doctor and the doctor's optional local fixture builders.
DESKTOP_CLI_SCRIPTS = (
    "scripts/build_macos_app_bundle.py",
    "scripts/build_companion_store_assets.py",
    "scripts/category_b_readiness_doctor.py",
    "scripts/category_b_domain_and_store_preflight.py",
    "scripts/build_mcpb_bundle.py",
    "scripts/build_release_distributions.py",
    "scripts/build_extension_archives.py",
)
REQUIRED_RUNTIME_RELS = ("compliahead", "bootstrap/cli_main.py", "apps/desktop_shell/deep_link_router.py", *DESKTOP_CLI_SCRIPTS)
FORBIDDEN_SEGMENTS: frozenset[str] = frozenset({".nomos42_data", ".compliahead_data", ".git", "__pycache__"})
EXECUTABLE_RELS: frozenset[str] = frozenset({"compliahead", "nomos"})


def _staged_mode(rel: str) -> int:
    bridge = Path(rel).match("platforms/*_plugin/scripts/run_mcp_bridge.py")
    return 0o755 if bridge or rel in EXECUTABLE_RELS or rel.startswith("scripts/hooks/") else 0o644


def _ensure_dir_0755(path: Path) -> None:
    """Create missing directories up to `path`, enforcing `0o755` even under a `0o077` umask."""
    missing: list[Path] = []
    cur = path
    while not os.path.lexists(cur):
        missing.append(cur)
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    for d in reversed(missing):
        d.mkdir(mode=0o755, exist_ok=True)
        os.chmod(d, 0o755)


def _write_regular_file(target: Path, payload: bytes, mode: int) -> None:
    """Create a new regular file (`O_EXCL | O_NOFOLLOW`), never following or replacing an existing path."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(target, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    os.chmod(target, mode)


def verify_staged_runtime(runtime_dir: Path) -> dict[str, Any]:
    """Re-walk the staged tree: regular files only, single link count, required files present, private paths absent."""
    problems: list[str] = []
    digest = hashlib.sha256()
    count = 0
    for dirpath, dirnames, filenames in os.walk(runtime_dir, followlinks=False):
        dirnames.sort()
        cur = Path(dirpath)
        for name in sorted(dirnames) + sorted(filenames):
            fp = cur / name
            rel = fp.relative_to(runtime_dir).as_posix()
            st = os.lstat(fp)
            if stat.S_ISLNK(st.st_mode):
                problems.append(f"SYMLINK:{rel}")
            elif name in filenames and (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1):
                problems.append(f"NOT_SINGLE_LINK_REGULAR_FILE:{rel}")
            if name.casefold() in EXCLUDED_BASENAMES or FORBIDDEN_SEGMENTS.intersection(rel.split("/")):
                problems.append(f"FORBIDDEN_PATH_STAGED:{rel}")
            if name in filenames and stat.S_ISREG(st.st_mode):
                if rel.startswith("scripts/") and not rel.startswith("scripts/hooks/") and rel not in DESKTOP_CLI_SCRIPTS:
                    problems.append(f"UNEXPECTED_RUNTIME_SCRIPT:{rel}")
                count += 1
                digest.update(rel.encode("utf-8") + b"\0" + hashlib.sha256(fp.read_bytes()).digest())
    for req in REQUIRED_RUNTIME_RELS:
        fp = runtime_dir / req
        if not fp.is_file() or fp.is_symlink():
            problems.append(f"REQUIRED_RUNTIME_FILE_MISSING:{req}")
    return {"ok": not problems, "problems": problems, "files_staged": count, "tree_sha256": digest.hexdigest()}


def build_tauri_bundle_overlay(runtime_dir: Path, relative_to: Path | None = None) -> dict[str, Any]:
    """Tauri v2 `--config` merge patch mapping the staged directory to `compliahead_runtime/` in the bundle."""
    resolved = Path(runtime_dir).resolve()
    src_key = resolved.as_posix()
    if relative_to is not None:
        try:
            src_key = Path(os.path.relpath(resolved, Path(relative_to).resolve())).as_posix()
        except ValueError:
            src_key = resolved.as_posix()
    return {"bundle": {"resources": {src_key.rstrip("/") + "/": f"{RUNTIME_DIR_NAME}/"}}}


def stage_tauri_runtime(stage_dir: Path, workspace_root: Path | None = None, relative_to: Path | None = None) -> dict[str, Any]:
    """Stage `<stage_dir>/compliahead_runtime/` and `<stage_dir>/tauri.bundle.overlay.json`; refuses a non-empty target."""
    ws = Path(workspace_root or ROOT).resolve()
    stage = Path(stage_dir).absolute()
    verify_no_symlink_ancestors(stage / OVERLAY_NAME)
    _ensure_dir_0755(stage)
    stage = stage.resolve()
    runtime_dir = stage / RUNTIME_DIR_NAME
    overlay_path = stage / OVERLAY_NAME
    if os.path.lexists(runtime_dir) or os.path.lexists(overlay_path):
        raise FileExistsError(f"STAGE_TARGET_EXISTS:{stage}")
    runtime_dir.mkdir(mode=0o755)
    os.chmod(runtime_dir, 0o755)
    for src in collect_clean_runtime_files(ws, BUNDLE_INCLUDE_PATHS + DESKTOP_CLI_SCRIPTS):
        rel = src.relative_to(ws).as_posix()
        target = runtime_dir / rel
        _ensure_dir_0755(target.parent)
        _write_regular_file(target, sanitize_bundled_payload(rel, src.read_bytes()), _staged_mode(rel))
    report = verify_staged_runtime(runtime_dir)
    if not report["ok"]:
        raise PermissionError(f"STAGED_RUNTIME_REJECTED:{report['problems'][:5]}")
    overlay = build_tauri_bundle_overlay(runtime_dir, relative_to=relative_to)
    _write_regular_file(overlay_path, (json.dumps(overlay, indent=2, sort_keys=True) + "\n").encode("utf-8"), 0o644)
    return {"status": "TAURI_RUNTIME_STAGED", "runtime_dir": str(runtime_dir), "overlay_path": str(overlay_path), "overlay": overlay, **report}


def main(argv: list[str] | None = None) -> int:
    """`python -I scripts/stage_tauri_runtime.py --stage-dir DIR [--workspace DIR] [--relative-to DIR]`."""
    os.umask(0o077)
    args = list(sys.argv[1:] if argv is None else argv)
    opts: dict[str, str] = {}
    idx = 0
    while idx < len(args):
        if args[idx] in ("--stage-dir", "--workspace", "--relative-to") and idx + 1 < len(args):
            opts[args[idx]], idx = args[idx + 1], idx + 2
        else:
            sys.stdout.write(json.dumps({"error": f"UNKNOWN_ARGUMENT:{args[idx][:60]}"}) + "\n")
            return 2
    if not opts.get("--stage-dir"):
        sys.stdout.write(json.dumps({"error": "STAGE_DIR_REQUIRED"}) + "\n")
        return 2
    try:
        report = stage_tauri_runtime(
            Path(opts["--stage-dir"]),
            Path(opts["--workspace"]) if opts.get("--workspace") else None,
            Path(opts["--relative-to"]) if opts.get("--relative-to") else None,
        )
    except (OSError, ValueError) as exc:
        sys.stdout.write(json.dumps({"error": f"{type(exc).__name__}:{str(exc)[:200]}"}, sort_keys=True) + "\n")
        return 2
    sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
