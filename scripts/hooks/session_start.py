#!/usr/bin/env python3
"""
Nomos-42 Bilingual Socketless SessionStart Hook (Antigravity protojson + Claude Code JSON).
Verifies host free-disk circuit breaker (25 GiB), 8-Framework Charter & CORE-VALUES SHA-256 pin,
and WORM SQLite ledger + CAS anchor integrity in <15ms.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)
os.umask(0o077)

IS_AGY_PROTOCOL = "--protocol=antigravity" in sys.argv[1:]
MAX_STDIN_BYTES = 1 * 1024 * 1024


def _warn_or_fail(exc: BaseException) -> int:
    if IS_AGY_PROTOCOL:
        sys.stdout.write(
            json.dumps({"injectSteps": [{"systemMessage": {"systemMessage": f"NOMOS_SESSION_START_WARNING: {type(exc).__name__}"}}]})
            + "\n"
        )
        return 0
    sys.stderr.write(f"NOMOS_SESSION_START_FAIL_CLOSED: {type(exc).__name__}: {exc}\n")
    return 2


ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

try:
    from engine import CrucibleDiskAndCoreGovernor  # noqa: E402
    from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
    from engine.policy_gate import PolicyGate  # noqa: E402
except BaseException as _import_exc:  # noqa: BLE001 - report structured warning under Antigravity
    raise SystemExit(_warn_or_fail(_import_exc)) from None


def main() -> int:
    try:
        raw_bytes = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1) if not sys.stdin.isatty() else b""
        if len(raw_bytes) > MAX_STDIN_BYTES:
            return _warn_or_fail(ValueError("STDIN_OVERSIZED"))
        payload: dict[str, Any] = {}
        if raw_bytes:
            try:
                raw = raw_bytes.decode("utf-8", errors="strict").strip()
                if raw:
                    parsed = json.loads(raw)
                    payload = parsed if isinstance(parsed, dict) else {}
            except UnicodeDecodeError as exc:
                return _warn_or_fail(exc)
            except (ValueError, RecursionError):
                payload = {}

        health = CrucibleDiskAndCoreGovernor.assert_host_resources_healthy(ROOT)
        ledger = PersistentWormLedgerFIM(ROOT)
        gate = PolicyGate(ROOT, ledger)
        profile = gate.get_active_profile()
        alerts = ledger.verify_and_self_heal(auto_restore=True, fast_path=True)
        lease = ledger.get_active_lease_globs()
        ledger.append_audit_event(
            "HOOK_SESSION_START",
            "SESSION_VERIFIED",
            {"profile": profile, "alerts_healed": alerts, "active_lease": lease, "free_gib": health["free_gib"]},
        )

        # Both Antigravity protojson SessionStart and Claude Code SessionStart accept '{}' cleanly
        _ = payload
        sys.stdout.write("{}\n")
        return 0
    except BaseException as exc:  # noqa: BLE001 - report structured warning under Antigravity
        return _warn_or_fail(exc)


if __name__ == "__main__":
    try:
        _rc = main()
    except BaseException as _exc:  # noqa: BLE001 - report structured warning under Antigravity
        _rc = _warn_or_fail(_exc)
    raise SystemExit(_rc)
