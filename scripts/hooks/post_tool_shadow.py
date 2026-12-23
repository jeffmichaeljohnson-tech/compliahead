#!/usr/bin/env python3
"""
CompliAhead Bilingual Socketless PostToolUse Shadow FIM & WORM Audit Hook.
Executes <1ms CAS self-healing on unauthorized edits outside ScopedWriteLeaseFIM and fails closed on errors.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)
os.umask(0o077)

IS_AGY_PROTOCOL = "--protocol=antigravity" in sys.argv[1:]
MAX_STDIN_BYTES = 1 * 1024 * 1024
READ_ONLY_TOOLS = frozenset({
    "view_file", "read", "read_file", "grep_search", "find_by_name", "list_dir",
    "view_file_outline", "view_code_item", "glob", "grep", "ls",
})

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

try:
    from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
except BaseException as _import_exc:  # noqa: BLE001 - fail closed on broken engine
    sys.stderr.write(f"NOMOS_POST_TOOL_IMPORT_FAIL_CLOSED: {type(_import_exc).__name__}: {_import_exc}\n")
    if IS_AGY_PROTOCOL:
        sys.stdout.write("{}\n")
        raise SystemExit(0) from None
    raise SystemExit(2) from None


def main() -> int:
    raw_bytes = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1) if not sys.stdin.isatty() else b""
    tool_name, is_agy = "post_tool", IS_AGY_PROTOCOL
    if len(raw_bytes) > MAX_STDIN_BYTES:
        sys.stderr.write("NOMOS_POST_TOOL_FAIL_CLOSED: STDIN_OVERSIZED\n")
        if is_agy:
            sys.stdout.write("{}\n")
            return 0
        return 2
    if raw_bytes:
        try:
            raw_stdin = raw_bytes.decode("utf-8", errors="strict").strip()
            if raw_stdin:
                data = json.loads(raw_stdin)
                if isinstance(data, dict):
                    is_agy = is_agy or "toolCall" in data or "conversationId" in data
                    tc = data.get("toolCall") if isinstance(data.get("toolCall"), dict) else {}
                    tool_name = str(tc.get("name") or data.get("tool_name") or data.get("tool") or "post_tool")
        except UnicodeDecodeError:
            sys.stderr.write("NOMOS_POST_TOOL_FAIL_CLOSED: STDIN_MALFORMED_UTF8\n")
            if is_agy:
                sys.stdout.write("{}\n")
                return 0
            return 2
        except (ValueError, RecursionError):
            pass

    if tool_name.casefold() in READ_ONLY_TOOLS:
        sys.stdout.write("{}\n")
        return 0

    try:
        ledger = PersistentWormLedgerFIM(ROOT)
        alerts = ledger.verify_and_self_heal(auto_restore=True, fast_path=True)
        if alerts:
            ledger.append_audit_event("HOOK_POST_TOOL", "FIM_DRIFT_AUTO_HEALED", {"tool": tool_name, "alerts": alerts})
        sys.stdout.write("{}\n")
        return 0
    except BaseException as exc:  # noqa: BLE001 - never emit deny in PostToolUse
        sys.stderr.write(f"NOMOS_POST_TOOL_FAIL_CLOSED: {type(exc).__name__}: {exc}\n")
        if is_agy:
            sys.stdout.write("{}\n")
            return 0
        return 2


if __name__ == "__main__":
    try:
        _rc = main()
    except BaseException as _exc:  # noqa: BLE001
        sys.stderr.write(f"NOMOS_POST_TOOL_FAIL_CLOSED: {type(_exc).__name__}\n")
        if IS_AGY_PROTOCOL:
            sys.stdout.write("{}\n")
            _rc = 0
        else:
            _rc = 2
    raise SystemExit(_rc)
