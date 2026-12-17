#!/usr/bin/env python3
"""Owner-TTY applicator for Wave-8 protected hardening (`scripts/apply_w8_protected_hardening.py`). Conformity: NOT CLAIMED."""

from __future__ import annotations

import argparse, ast, hashlib, importlib.util, json, os, stat, subprocess, sys  # noqa: E401
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
STAGED_DIR = REPO_ROOT / "patches" / "staged"
sys.path[:0] = [] if str(REPO_ROOT) in sys.path else [str(REPO_ROOT)]

from scripts.apply_win32_protected_locks import _atomic_write, _read_regular, deferred_signals, read_owner_confirmation, verify_authority_key  # noqa: E402

inferred_anger_or_yelling: bool = False
SEAL_EVENT = "WAVE8_HARDENING_V23"
MAX_LOC: dict[str, int] = {"engine/integrity_ledger.py": 315, "engine/hook_shell_and_payload.py": 260}
TARGETS: tuple[tuple[str, str, int], ...] = (
    ("engine/integrity_ledger.py", "integrity_ledger_v23.py", 0o600),
    ("engine/hook_shell_and_payload.py", "hook_shell_and_payload_w8.py", 0o644),
    ("scripts/hooks/stop_gate.py", "stop_gate_v23.py", 0o700),
    ("scripts/hooks/post_tool_shadow.py", "post_tool_shadow_w8.py", 0o755),
    (".agents/plugins/nomos42/skills/ai-governance-architect/SKILL.md", "SKILL_v23.md", 0o600),
    (".claude/skills/ai-governance-architect/SKILL.md", "SKILL_v23.md", 0o600),
    (".claude/settings.json", "claude_settings_w8.json", 0o644),
    (".agents/plugins/nomos42/hooks.json", "agents_hooks_w8.json", 0o644),
    ("governance/AIMS_AND_GDPR_CHARTER.json", "@charter_ws@", 0o600),
)


def _render_target(rel: str, staged_spec: str, before: str, staged_dir: Path) -> str:
    if staged_spec == "@charter_ws@":
        doc = json.loads(before)
        doc["workspace_root"] = "."
        return json.dumps(doc, indent=2) + "\n"
    raw = _read_regular(staged_dir / staged_spec)
    if rel != "engine/integrity_ledger.py":
        return raw
    w32_path = staged_dir / "integrity_ledger_v23_win32_lock.py"
    spec = importlib.util.spec_from_file_location("_w8_w32_il", w32_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"WIN32_LOCK_MODULE_UNLOADABLE:{w32_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return str(mod.render_win32_safe_integrity_ledger(raw))


def evaluate(workspace_root: Path, staged_dir: Path = STAGED_DIR) -> tuple[dict[str, Any], dict[str, str]]:
    report, patched = {}, {}
    for rel, spec_name, _mode in TARGETS:
        try:
            before = _read_regular(workspace_root / rel)
            after = _render_target(rel, spec_name, before, staged_dir)
            if rel.endswith(".py"):
                ast.parse(after, filename=rel)
            elif rel.endswith(".json"):
                json.loads(after)
            post_loc = len(after.splitlines())
            if rel in MAX_LOC and post_loc > MAX_LOC[rel]:
                raise ValueError(f"LOC_EXCEEDS_{MAX_LOC[rel]}:{post_loc}")
        except (OSError, ValueError, SyntaxError, ImportError) as exc:
            report[rel] = {"error": f"{type(exc).__name__}:{str(exc)[:160]}", "ast_valid": False}
            continue
        digs = {f"sha256_{k}": hashlib.sha256(v.encode("utf-8")).hexdigest() for k, v in (("before", before), ("after", after))}
        report[rel] = {"already_applied": before == after, "post_loc": post_loc, **digs, "ast_valid": True}
        patched[rel] = after
    return report, patched


def confirmation_token(report: dict[str, Any]) -> str:
    joined = "|".join(f"{rel}:{report[rel]['sha256_after']}" for rel, *_ in TARGETS)
    return "APPLY-W8-" + hashlib.sha256(joined.encode("utf-8")).hexdigest()[:8].upper()


def apply_patches(workspace_root: Path, report: dict[str, Any], patched: dict[str, str], enforce_modes: bool = False) -> list[str]:
    if any("error" in row for row in report.values()):
        raise PermissionError("W8_APPLY_REFUSED_TARGET_ERRORS")
    written: list[tuple[str, str, int]] = []
    with deferred_signals():
        try:
            for rel, _spec, mode in TARGETS:
                if report[rel]["already_applied"]:
                    continue
                path = workspace_root / rel
                before = _read_regular(path)
                if hashlib.sha256(before.encode("utf-8")).hexdigest() != report[rel]["sha256_before"]:
                    raise PermissionError(f"W8_APPLY_TARGET_CHANGED:{rel}")
                prior_mode = stat.S_IMODE(os.lstat(path).st_mode)
                _atomic_write(path, patched[rel], mode if enforce_modes else (prior_mode or mode))
                written.append((rel, before, prior_mode or mode))
        except BaseException as exc:
            stuck = []
            for rel, before, prior_mode in reversed(written):
                try:
                    _atomic_write(workspace_root / rel, before, prior_mode)
                except OSError:
                    stuck.append(rel)
            if stuck:
                raise OSError(f"W8_ROLLBACK_INCOMPLETE:{','.join(stuck)}") from exc
            raise
    return [rel for rel, _before, _mode in written]


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Evaluate or apply staged Wave-8 protected-path hardening.")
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
        print(json.dumps({"error": f"{type(exc).__name__}:{str(exc)[:160]}"}, indent=2, sort_keys=True))
        return 2
    report, patched = evaluate(ws)
    failed = any("error" in row for row in report.values())
    if not args.apply:
        print(json.dumps({"targets": report, "authority_key": authority} if args.verify_authority_key else report, indent=2, sort_keys=True))
        return 2 if failed else 0 if args.dry_run or all(row["already_applied"] for row in report.values()) else 1
    if failed or not sys.stdin.isatty():
        print(json.dumps({"status": "W8_APPLY_REFUSED" if failed else "W8_APPLY_REQUIRES_OWNER_TTY", "targets": report}, indent=2, sort_keys=True))
        return 2
    token = confirmation_token(report)
    print(json.dumps(report, indent=2, sort_keys=True))
    if read_owner_confirmation(f"Review the targets above, then type {token} at the physical console to apply: ") != token:
        sys.stderr.write("W8_APPLY_CONFIRMATION_MISMATCH: nothing was written.\n")
        return 2
    written = apply_patches(ws, report, patched, enforce_modes=args.enforce_canonical_modes)
    print(json.dumps({"status": "W8_PATCHES_APPLIED", "written": written, "authority_key": authority, "seal_event": SEAL_EVENT}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
