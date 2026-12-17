#!/usr/bin/env python3
"""
Nomos-42 Staged Hook Hardening Patch (`patches/staged/hooks_v23_hardened.py`).

Stage only: `scripts/hooks/*` are WORM-sealed, so this module never writes to them. It renders the hardened
source of each hook to stdout for review; applying it needs a human-approved step-up ticket.

Supports both upgrading legacy unhardened hook sources and idempotently verifying already-hardened Phase 23 hook sources,
while rejecting unrelated or drifted sources with `ValueError("PATCH_DRIFT:...")`.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

PATCH_STATUS = "STAGED_REQUIRES_HUMAN_STEPUP"
ROOT = Path(__file__).resolve().parents[2]

PRE_TOOL_GATE_REPLACEMENTS: tuple[tuple[str, str], ...] = (
    (
        'WRITE_TOOLS = {"write", "edit", "multiedit", "write_file", "edit_file", "notebookedit"}',
        "WRITE_TOOLS = {\n"
        '    "write", "edit", "multiedit", "write_file", "edit_file", "notebookedit",\n'
        '    "write_to_file", "replace_file_content", "multi_replace_file_content",\n'
        "}",
    ),
    (
        'raw_path = str(inp.get("file_path") or inp.get("path") or inp.get("Path") or "")',
        'raw_path = str(inp.get("file_path") or inp.get("path") or inp.get("Path") or inp.get("TargetFile") or "")',
    ),
    (
        "    if not raw_stdin:\n"
        "        return 0\n"
        "    try:\n"
        "        payload = json.loads(raw_stdin)\n"
        "    except json.JSONDecodeError:\n"
        "        return 0\n",
        "    if not raw_stdin:\n"
        '        sys.stderr.write("NOMOS_HOOK_STDIN_EMPTY_FAIL_CLOSED\\n")\n'
        "        return 2\n"
        "    try:\n"
        "        payload = json.loads(raw_stdin)\n"
        "    except json.JSONDecodeError:\n"
        '        sys.stderr.write("NOMOS_HOOK_STDIN_MALFORMED_FAIL_CLOSED\\n")\n'
        "        return 2\n"
        "    if not isinstance(payload, dict):\n"
        '        sys.stderr.write("NOMOS_HOOK_STDIN_NOT_OBJECT_FAIL_CLOSED\\n")\n'
        "        return 2\n",
    ),
    (
        "if any(rel_path == p or rel_path.startswith(p) for p in IMMUTABLE_PROTECTED_PREFIXES):",
        'if any(rel_path == p.rstrip("/") or rel_path.startswith(p if p.endswith("/") else p + "/") for p in IMMUTABLE_PROTECTED_PREFIXES):',
    ),
)

STOP_GATE_REPLACEMENTS: tuple[tuple[str, str], ...] = (
    ("#!/opt/homebrew/bin/python3 -I\n", "#!/usr/bin/env python3\n"),
    ("if not t_path.is_file():", "if t_path.is_symlink() or not t_path.is_file():"),
)

ALREADY_HARDENED_MARKERS: dict[str, tuple[str, ...]] = {
    "pre_tool_gate": (
        '"write_to_file", "replace_file_content", "multi_replace_file_content"',
        'inp.get("TargetFile")',
        "NOMOS_HOOK_STDIN_EMPTY_FAIL_CLOSED",
        "NOMOS_HOOK_STDIN_MALFORMED_FAIL_CLOSED",
        "NOMOS_HOOK_STDIN_NOT_OBJECT_FAIL_CLOSED",
        "is_immutable_protected_path(rel_path, IMMUTABLE_PROTECTED_PREFIXES)",
        "NOMOS_SCOPED_LEASE_INVALID_FAIL_CLOSED",
        "NOMOS_PRE_TOOL_IMPORT_FAIL_CLOSED",
    ),
    "stop_gate": (
        "#!/usr/bin/env python3\n",
        "if t_path.is_symlink() or not t_path.is_file():",
        "NOMOS_STOP_GATE_FAIL_CLOSED",
    ),
}

HOOK_REPLACEMENTS: dict[str, tuple[tuple[str, str], ...]] = {
    "pre_tool_gate": PRE_TOOL_GATE_REPLACEMENTS,
    "stop_gate": STOP_GATE_REPLACEMENTS,
}


def render_hardened_hook(name: str, source: str) -> str:
    """Return hardened source; raises `ValueError('PATCH_DRIFT:...')` if `source` matches neither legacy nor hardened hook."""
    markers = ALREADY_HARDENED_MARKERS[name]
    if all(m in source for m in markers):
        return source
    rendered = source
    for old, new in HOOK_REPLACEMENTS[name]:
        if rendered.count(old) != 1:
            raise ValueError(f"PATCH_DRIFT:{name}:{old.splitlines()[0][:60]}")
        rendered = rendered.replace(old, new)
    return rendered


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render hardened hook source to stdout. Never writes to scripts/hooks.")
    parser.add_argument("--render", required=True, choices=sorted(HOOK_REPLACEMENTS))
    args = parser.parse_args(argv)
    source = (ROOT / "scripts" / "hooks" / f"{args.render}.py").read_text(encoding="utf-8")
    sys.stdout.write(render_hardened_hook(args.render, source))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
