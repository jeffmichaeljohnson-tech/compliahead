#!/usr/bin/env python3
"""Owner-TTY applicator for v23.0.1 protected manifest version bump (`scripts/apply_w21_version_bump.py`). Conformity: NOT CLAIMED."""

from __future__ import annotations

import argparse, hashlib, json, os, stat, subprocess, sys  # noqa: E401
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [] if str(REPO_ROOT) in sys.path else [str(REPO_ROOT)]

from scripts.apply_win32_protected_locks import _atomic_write, _read_regular, deferred_signals, read_owner_confirmation, verify_authority_key  # noqa: E402

inferred_anger_or_yelling: bool = False
TARGET_VERSION = "23.0.1"
SEAL_EVENT = "WAVE21_V23_0_1_SEAL"
TARGETS: tuple[tuple[str, str, int], ...] = (
    (".claude-plugin/plugin.json", "patches/staged/claude_plugin_v23.json", 0o600),
    (".claude-plugin/marketplace.json", "patches/staged/claude_marketplace_v23.json", 0o600),
)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _err_json(code: str, exc: BaseException) -> str:
    return json.dumps({"error": f"{code}:{type(exc).__name__}:{str(exc)[:160]}"}, indent=2, sort_keys=True)


def _validate_manifest(dst_rel: str, raw: str) -> None:
    doc = json.loads(raw)
    if not isinstance(doc, dict):
        raise ValueError("STAGED_MANIFEST_MUST_BE_JSON_OBJECT")
    if dst_rel == ".claude-plugin/plugin.json" and doc.get("version") != TARGET_VERSION:
        raise ValueError(f"PLUGIN_VERSION_MISMATCH:{doc.get('version')!r}")
    if dst_rel == ".claude-plugin/marketplace.json":
        plugins = doc.get("plugins")
        if not isinstance(plugins, list) or not plugins or not isinstance(plugins[0], dict) or plugins[0].get("version") != TARGET_VERSION:
            raise ValueError("MARKETPLACE_PLUGIN_VERSION_MISMATCH")


def evaluate(workspace_root: Path) -> tuple[dict[str, Any], dict[str, str]]:
    report, payloads = {}, {}
    for dst_rel, src_rel, _mode in TARGETS:
        try:
            before = _read_regular(workspace_root / dst_rel)
            after = _read_regular(workspace_root / src_rel)
            _validate_manifest(dst_rel, after)
        except (OSError, ValueError) as exc:
            report[dst_rel] = {"error": f"{type(exc).__name__}:{str(exc)[:160]}", "valid": False}
            continue
        digs = {f"sha256_{k}": _sha256(v) for k, v in (("before", before), ("after", after))}
        report[dst_rel] = {"already_applied": before == after, "valid": True, **digs}
        payloads[dst_rel] = after
    return report, payloads


def confirmation_token(report: dict[str, Any]) -> str:
    joined = "|".join(f"{rel}:{report[rel]['sha256_after']}" for rel, *_ in TARGETS)
    return "APPLY-W21-" + _sha256(joined)[:8].upper()


def _rollback_writes(workspace_root: Path, written: list[tuple[str, str, int]], exc: BaseException) -> None:
    stuck = []
    for dst_rel, before, prior_mode in reversed(written):
        try:
            _atomic_write(workspace_root / dst_rel, before, prior_mode)
        except OSError:
            stuck.append(dst_rel)
    if stuck:
        raise OSError(f"W21_ROLLBACK_INCOMPLETE:{','.join(stuck)}") from exc


def apply_bump(workspace_root: Path, report: dict[str, Any], payloads: dict[str, str], enforce_modes: bool = False) -> list[str]:
    if any("error" in row for row in report.values()):
        raise PermissionError("W21_APPLY_REFUSED_TARGET_ERRORS")
    written: list[tuple[str, str, int]] = []
    try:
        for dst_rel, _src_rel, mode in TARGETS:
            if report[dst_rel]["already_applied"]:
                continue
            path = workspace_root / dst_rel
            before = _read_regular(path)
            if _sha256(before) != report[dst_rel]["sha256_before"]:
                raise PermissionError(f"W21_APPLY_TARGET_CHANGED:{dst_rel}")
            prior_mode = stat.S_IMODE(os.lstat(path).st_mode)
            _atomic_write(path, payloads[dst_rel], mode if enforce_modes else (prior_mode or mode))
            written.append((dst_rel, before, prior_mode or mode))
    except BaseException as exc:
        _rollback_writes(workspace_root, written, exc)
        raise
    return [dst_rel for dst_rel, _before, _mode in written]


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Apply v23.0.1 version bump to protected Claude manifests.")
    p.add_argument("--workspace-root", default=str(REPO_ROOT))
    m = p.add_mutually_exclusive_group(required=True)
    for flag in ("--dry-run", "--verify", "--apply"):
        m.add_argument(flag, action="store_true")
    p.add_argument("--verify-authority-key", action="store_true")
    p.add_argument("--enforce-canonical-modes", action="store_true")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = _parse_args(argv)
    ws = Path(os.path.realpath(args.workspace_root))
    try:
        authority = verify_authority_key(ws) if args.verify_authority_key or args.apply else {"status": "NOT_CHECKED"}
    except (OSError, ImportError, SyntaxError, ValueError, RecursionError, subprocess.SubprocessError) as exc:
        print(_err_json("W21_AUTHORITY_KEY_ERROR", exc))
        return 2
    report, payloads = evaluate(ws)
    failed = any("error" in row for row in report.values())
    if not args.apply:
        out = {"targets": report, "authority_key": authority} if args.verify_authority_key else report
        print(json.dumps(out, indent=2, sort_keys=True))
        return 2 if failed else 0 if args.dry_run or all(r["already_applied"] for r in report.values()) else 1
    if failed or not sys.stdin.isatty():
        print(json.dumps({"status": "W21_APPLY_REFUSED" if failed else "W21_APPLY_REQUIRES_OWNER_TTY", "targets": report}, indent=2, sort_keys=True))
        return 2
    token = confirmation_token(report)
    print(json.dumps(report, indent=2, sort_keys=True))
    try:
        if read_owner_confirmation(f"Review the targets above, then type {token} at the physical console to apply: ") != token:
            sys.stderr.write("W21_APPLY_CONFIRMATION_MISMATCH: nothing was written.\n")
            return 2
        with deferred_signals():
            written = apply_bump(ws, report, payloads, enforce_modes=args.enforce_canonical_modes)
            print(json.dumps({"status": "W21_VERSION_BUMP_APPLIED", "written": written, "authority_key": authority, "seal_event": SEAL_EVENT}, indent=2, sort_keys=True))
    except (OSError, ValueError) as exc:
        print(_err_json("W21_APPLY_FAILED", exc))
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
