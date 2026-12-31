"""HMAC-bound Gate 2 FIM scoping and `.git/hooks` + `.git/config` supply-chain checks."""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Any

GOVERNANCE_PATHS: frozenset[str] = frozenset({
    "governance/AIMS_AND_GDPR_CHARTER.json",
    "governance/HUMAN_AI_COMPLIANCE_COVENANT.json",
    "governance/CORE_VALUES.md",
    "governance/CORE-VALUES-MASTER.md",
    "governance/AIMS_POLICY.md",
    "governance/INCIDENT_RESPONSE_PLAN.md",
})

SUPPLY_CHAIN_EXACT: frozenset[str] = frozenset({
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "pyproject.toml",
    "poetry.lock",
    "uv.lock",
    "Cargo.toml",
    "Cargo.lock",
    "vercel.json",
    "Makefile",
    "Dockerfile",
    ".envrc",
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    ".mcp.json",
})

SUPPLY_CHAIN_PREFIXES: tuple[str, ...] = (
    ".github/",
    ".codex/",
    ".vscode/",
    ".claude/",
    ".claude-plugin/",
    ".agents/",
    "engine/",
    "scripts/hooks/",
)

_NON_PATH_ALERT_TOKENS: tuple[str, ...] = (
    "LEDGER",
    "ANCHOR",
    "AUTHORITY",
    "LEASE",
    "HARDLINK",
    "SYMLINK",
    "ROLLBACK",
    "MERKLE",
    "CHAIN",
    "SIGNATURE",
    "TAMPER",
)

_HOOKS_PATH_RE = re.compile(r"^\s*hooksPath\s*=", re.IGNORECASE | re.MULTILINE)


_PATH_ALERT_PREFIXES: tuple[str, ...] = (
    "RED_FLAG_FILE_DELETED:",
    "RED_FLAG_FILE_MODIFIED:",
    "RED_FLAG_ROGUE_FILE:",
)


def _extract_alert_relpath(alert: str) -> str | None:
    """Extract normalized workspace-relative path from exact FIM path-alert prefixes; None blocks always."""
    raw = str(alert or "").strip()
    for pref in _PATH_ALERT_PREFIXES:
        if raw.startswith(pref):
            cand = raw[len(pref):].strip().replace("\\", "/")
            if cand.startswith("./"):
                cand = cand[2:]
            return cand if cand else None
    return None


def is_protected_in_scoped_fim(rel_path: str) -> bool:
    """Return True if `rel_path` must remain locked under `governance_and_supply_chain` Gate 2."""
    norm = rel_path.replace("\\", "/")
    if norm.startswith("./"):
        norm = norm[2:]
    if norm in GOVERNANCE_PATHS or norm in SUPPLY_CHAIN_EXACT:
        return True
    name = norm.rsplit("/", 1)[-1]
    if name.startswith("Dockerfile"):
        return True
    return any(norm.startswith(pref) for pref in SUPPLY_CHAIN_PREFIXES)


def verify_git_hooks_and_config(root: Path, covenant_data: dict[str, Any]) -> list[str]:
    """Explicitly check `.git/hooks/*` and `.git/config` (`hooksPath`) because FIM skips `.git/`."""
    alerts: list[str] = []
    git_dir = root / ".git"
    if not os.path.lexists(git_dir):
        return alerts
    if git_dir.is_symlink() or not git_dir.is_dir():
        return ["GIT_DIR_SYMLINK_OR_INVALID"]
    git_config = git_dir / "config"
    if os.path.lexists(git_config):
        if git_config.is_symlink() or not git_config.is_file():
            alerts.append("GIT_CONFIG_SYMLINK_OR_INVALID")
        else:
            try:
                cfg_text = git_config.read_text(encoding="utf-8", errors="ignore")
                if _HOOKS_PATH_RE.search(cfg_text):
                    alerts.append("GIT_CONFIG_HOOKSPATH_OVERRIDE")
            except OSError:
                alerts.append("GIT_CONFIG_UNREADABLE")
    digests = covenant_data.get("git_hook_digests")
    expected_map = digests if isinstance(digests, dict) else {}
    for hook_name in ("pre-commit", "pre-push"):
        hook_path = git_dir / "hooks" / hook_name
        expected_sha = str(expected_map.get(hook_name) or "").strip().lower()
        if not os.path.lexists(hook_path):
            if expected_sha:
                alerts.append(f"GIT_HOOK_MISSING:{hook_name}")
            continue
        if hook_path.is_symlink() or not hook_path.is_file():
            alerts.append(f"GIT_HOOK_SYMLINK_OR_INVALID:{hook_name}")
            continue
        try:
            raw = hook_path.read_bytes()
        except OSError:
            alerts.append(f"GIT_HOOK_UNREADABLE:{hook_name}")
            continue
        actual_sha = hashlib.sha256(raw).hexdigest()
        if expected_sha and actual_sha != expected_sha:
            alerts.append(f"GIT_HOOK_DIGEST_MISMATCH:{hook_name}")
        elif not expected_sha and b"publish_gate" not in raw:
            continue
    return alerts


def evaluate_gate2_fim(root: Path, ledger: Any, covenant_data: dict[str, Any], tier: str) -> list[str]:
    """Return Gate 2 blocking alerts respecting HMAC-bound `fim_scope` (always `whole_tree` in `emergency`)."""
    raw_scope = str(covenant_data.get("fim_scope") or "whole_tree").strip()
    fim_scope = "whole_tree" if (tier == "emergency" or raw_scope != "governance_and_supply_chain") else raw_scope
    try:
        fim_alerts = list(ledger.verify_and_self_heal(auto_restore=False, fast_path=False))
    except PermissionError as exc:
        return [f"FIM_PERMISSION_ERROR:{type(exc).__name__}"]
    if fim_scope == "whole_tree":
        return fim_alerts + verify_git_hooks_and_config(root, covenant_data)
    kept: list[str] = []
    for alert in fim_alerts:
        rel = _extract_alert_relpath(alert)
        if rel is None or is_protected_in_scoped_fim(rel):
            kept.append(alert)
    kept.extend(verify_git_hooks_and_config(root, covenant_data))
    return kept


__all__ = [
    "GOVERNANCE_PATHS",
    "SUPPLY_CHAIN_EXACT",
    "SUPPLY_CHAIN_PREFIXES",
    "evaluate_gate2_fim",
    "is_protected_in_scoped_fim",
    "verify_git_hooks_and_config",
]
