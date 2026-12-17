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

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine import CrucibleDiskAndCoreGovernor  # noqa: E402
from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
from engine.policy_gate import PolicyGate  # noqa: E402


def main() -> int:
    raw = sys.stdin.read().strip() if not sys.stdin.isatty() else ""
    payload: dict[str, Any] = {}
    if raw:
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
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


if __name__ == "__main__":
    raise SystemExit(main())
