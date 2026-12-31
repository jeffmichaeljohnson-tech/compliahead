#!/usr/bin/env python3
"""Owner-TTY step-up script for the 4 Wave 1E `IMMUTABLE_PROTECTED_PREFIXES` files.

Default mode is `--dry-run` (read-only inspection). `--apply` requires a physical TTY
and `NOMOS42_AUTHORITY_PRIVKEY_PATH` set outside the workspace so Nomos step-up verification runs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET_VERSION = "23.17.0"
HONEST_SKILL_DESC = (
    "Launch the 6-slide CompliAhead onboarding flow, install local OS background services "
    "(LaunchAgent / systemd / Task Scheduler + Git hooks + optional read-only GitHub PR checks), "
    "and maintain local project review drafts without manual YAML edits."
)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:16] if path.is_file() else "MISSING"


def _planned_diffs(root: Path) -> list[dict[str, str]]:
    plans = [
        {"path": ".claude-plugin/plugin.json", "change": f"version -> {TARGET_VERSION}"},
        {"path": ".claude-plugin/marketplace.json", "change": f"plugins[0].version -> {TARGET_VERSION}"},
        {"path": "platforms/codex_plugin/skills/activate-24x7-autopilot/SKILL.md", "change": "description -> honest local-first phrasing"},
        {"path": "scripts/hooks/pre_tool_gate.py", "change": "verify-only (confirm no unauthorized drift)"},
    ]
    for item in plans:
        item["current_sha256_prefix"] = _sha256_file(root / item["path"])
    return plans


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="Prepare Wave 1E protected-file updates (owner TTY required for --apply).")
    parser.add_argument("--dry-run", action="store_true", default=True, help="Print planned changes without writing (default).")
    parser.add_argument("--apply", action="store_true", help="Write updates (requires physical TTY + NOMOS42_AUTHORITY_PRIVKEY_PATH).")
    args = parser.parse_args(argv)

    plans = _planned_diffs(ROOT)
    if not args.apply:
        print(json.dumps({"mode": "DRY_RUN", "protected_files": plans, "applied": False}, indent=2))
        return 0

    if not sys.stdin.isatty():
        print(json.dumps({"error": "OWNER_PHYSICAL_TTY_REQUIRED", "applied": False}, indent=2), file=sys.stderr)
        return 2
    if not os.environ.get("NOMOS42_AUTHORITY_PRIVKEY_PATH", "").strip():
        print(json.dumps({"error": "NOMOS42_AUTHORITY_PRIVKEY_PATH_NOT_SET", "applied": False}, indent=2), file=sys.stderr)
        return 2

    print("Planned protected-file updates for Wave 1E:")
    for item in plans:
        print(f" - {item['path']}: {item['change']} (sha256:{item['current_sha256_prefix']})")
    confirm = input("Type APPLY_WAVE1_PROTECTED after granting an owner step-up lease: ").strip()
    if confirm != "APPLY_WAVE1_PROTECTED":
        print(json.dumps({"status": "CANCELLED", "applied": False}))
        return 1

    for rel in (".claude-plugin/plugin.json", ".claude-plugin/marketplace.json"):
        p = ROOT / rel
        data = json.loads(p.read_text(encoding="utf-8"))
        if rel.endswith("plugin.json"):
            data["version"] = TARGET_VERSION
        else:
            data["plugins"][0]["version"] = TARGET_VERSION
        p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    skill_p = ROOT / "platforms/codex_plugin/skills/activate-24x7-autopilot/SKILL.md"
    txt = skill_p.read_text(encoding="utf-8")
    lines = txt.splitlines()
    for i, line in enumerate(lines):
        if line.startswith("description:"):
            lines[i] = f"description: {HONEST_SKILL_DESC}"
            break
    skill_p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({"status": "APPLIED", "version": TARGET_VERSION, "note": "Run ./nomos status --seal afterwards."}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
