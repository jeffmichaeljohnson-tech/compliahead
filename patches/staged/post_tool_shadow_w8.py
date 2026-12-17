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

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

try:
    from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
except BaseException as _import_exc:  # noqa: BLE001 - fail closed on broken engine
    sys.stderr.write(f"NOMOS_POST_TOOL_IMPORT_FAIL_CLOSED: {type(_import_exc).__name__}: {_import_exc}\n")
    sys.stdout.write(json.dumps({"decision": "deny", "reason": "NOMOS_POST_TOOL_IMPORT_FAIL_CLOSED"}) + "\n")
    raise SystemExit(2)


def main() -> int:
    raw_stdin = sys.stdin.read().strip() if not sys.stdin.isatty() else ""
    tool_name, is_agy = "post_tool", False
    if raw_stdin:
        try:
            data = json.loads(raw_stdin)
            if isinstance(data, dict):
                is_agy = "toolCall" in data or "conversationId" in data
                tc = data.get("toolCall") if isinstance(data.get("toolCall"), dict) else {}
                tool_name = str(tc.get("name") or data.get("tool_name") or data.get("tool") or "post_tool")
        except json.JSONDecodeError:
            pass

    try:
        ledger = PersistentWormLedgerFIM(ROOT)
        alerts = ledger.verify_and_self_heal(auto_restore=True, fast_path=True)
        if alerts:
            ledger.append_audit_event("HOOK_POST_TOOL", "FIM_DRIFT_AUTO_HEALED", {"tool": tool_name, "alerts": alerts})
        sys.stdout.write("{}\n")
        return 0
    except BaseException as exc:  # noqa: BLE001 - fail closed on internal error
        reason = f"NOMOS_POST_TOOL_FAIL_CLOSED: {type(exc).__name__}: {exc}"
        if is_agy:
            sys.stdout.write(json.dumps({"decision": "deny", "reason": reason}) + "\n")
        else:
            sys.stderr.write(reason + "\n")
        return 2


if __name__ == "__main__":
    try:
        _rc = main()
    except BaseException as _exc:  # noqa: BLE001
        sys.stderr.write(f"NOMOS_POST_TOOL_FAIL_CLOSED: {type(_exc).__name__}\n")
        _rc = 2
    raise SystemExit(_rc)
