#!/usr/bin/env python3
"""
Nomos-42 Bilingual Socketless Stop Gate Hook (`v23.0.0` — Antigravity `transcriptPath` + Claude Code JSON).
Reads the trailing 64 KiB of `transcriptPath` in O(1) when running in Antigravity so F57 and `#1 ZERO REMARKS`
evaluate the live assistant response across both Antigravity and Claude Code.
Refuses symlinked transcript paths (`RF-SEC-02`) and handles non-dict JSON safely.
Fails closed (`AUD-08`): engine import errors, charter / `CORE-VALUES-MASTER.md` drift and internal exceptions exit 2
(`NOMOS_STOP_GATE_FAIL_CLOSED`); when `stop_hook_active` is set the gate reports and exits 0 so a stop loop cannot form.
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

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def extract_last_assistant_message(payload: dict[str, Any]) -> str:
    direct = str(payload.get("last_assistant_message") or payload.get("response") or "")
    if direct:
        return direct
    t_path_raw = str(payload.get("transcriptPath") or payload.get("transcript_path") or "")
    if not t_path_raw:
        return ""
    t_path = Path(t_path_raw)
    if t_path.is_symlink() or not t_path.is_file():
        return ""
    try:
        size = t_path.stat().st_size
        with t_path.open("rb") as fh:
            if size > 65536:
                fh.seek(size - 65536)
            tail = fh.read().decode("utf-8", errors="replace")
        for line in reversed(tail.splitlines()):
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                step = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if isinstance(step, dict) and step.get("type") == "PLANNER_RESPONSE" and step.get("content"):
                return str(step["content"])
    except OSError:
        return ""
    return ""


def main() -> int:
    raw_bytes = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1) if not sys.stdin.isatty() else b""
    if len(raw_bytes) > MAX_STDIN_BYTES:
        if IS_AGY_PROTOCOL:
            sys.stdout.write(json.dumps({"decision": "stop"}) + "\n")
            return 0
        sys.stderr.write("NOMOS_STOP_GATE_FAIL_CLOSED: STDIN_OVERSIZED\n")
        return 2
    payload: dict[str, Any] = {}
    if raw_bytes:
        try:
            raw_stdin = raw_bytes.decode("utf-8", errors="strict").strip()
            if raw_stdin:
                parsed = json.loads(raw_stdin)
                payload = parsed if isinstance(parsed, dict) else {}
        except UnicodeDecodeError:
            if IS_AGY_PROTOCOL:
                sys.stdout.write(json.dumps({"decision": "stop"}) + "\n")
                return 0
            sys.stderr.write("NOMOS_STOP_GATE_FAIL_CLOSED: STDIN_MALFORMED_UTF8\n")
            return 2
        except (ValueError, RecursionError):
            payload = {}

    is_agy = IS_AGY_PROTOCOL or "terminationReason" in payload or "conversationId" in payload or "transcriptPath" in payload
    stop_hook_active = bool(payload.get("continuationActive") or payload.get("stop_hook_active", False))
    term_reason = str(payload.get("terminationReason") or "")
    non_normal_term = is_agy and bool(term_reason) and term_reason != "NO_TOOL_CALL"
    try:
        return _gate(payload, is_agy, stop_hook_active)
    except BaseException as exc:  # noqa: BLE001 - import errors, charter drift and internal errors must not allow a stop
        reason = f"NOMOS_STOP_GATE_FAIL_CLOSED: {type(exc).__name__}: {exc}"
        if is_agy:
            no_continue = stop_hook_active or non_normal_term
            sys.stdout.write(json.dumps({"decision": "stop" if no_continue else "continue", "reason": reason}) + "\n")
            return 0
        sys.stderr.write(reason + "\n")
        return 0 if stop_hook_active else 2


def _gate(payload: dict[str, Any], is_agy: bool, stop_hook_active: bool) -> int:
    from engine import ScanContext
    from engine.integrity_ledger import PersistentWormLedgerFIM
    from engine.policy_gate import PolicyGate

    term_reason = str(payload.get("terminationReason") or "")
    if is_agy and term_reason and term_reason != "NO_TOOL_CALL":
        try:
            ledger = PersistentWormLedgerFIM(ROOT)
            ledger.append_audit_event("HOOK_STOP_GATE", "TURN_SEAL_TERMINATED", {"termination_reason": term_reason})
        except BaseException:  # noqa: BLE001 - best-effort audit seal on non-normal termination
            pass
        sys.stdout.write(json.dumps({"decision": "stop"}) + "\n")
        return 0

    assistant_msg = extract_last_assistant_message(payload)
    ledger = PersistentWormLedgerFIM(ROOT)
    alerts = ledger.verify_and_self_heal(auto_restore=True, fast_path=True)
    gate = PolicyGate(ROOT, ledger)
    profile = gate.get_active_profile()
    if not stop_hook_active and assistant_msg:
        decision = gate.evaluate_context(
            ScanContext(action_type="STOP_GATE", tool_name="assistant_stop", content_text=assistant_msg, governance_profile=profile)
        )
        crit = [f for f in decision.findings if f.severity in ("CRITICAL", "HIGH") or f.code == "ZERO_REMARKS_VIOLATION"]
        if crit:
            reason = f"NOMOS_STOP_GATE_F57_BLOCK: {crit[0].code} — {crit[0].message}"
            if is_agy:
                sys.stdout.write(json.dumps({"decision": "continue", "reason": reason}) + "\n")
                return 0
            sys.stderr.write(reason + "\n")
            return 2

    ledger.append_audit_event("HOOK_STOP_GATE", "TURN_SEAL_VERIFIED", {"healed_alerts": alerts})
    if is_agy:
        sys.stdout.write(json.dumps({"decision": "stop"}) + "\n")
    return 0


if __name__ == "__main__":
    try:
        _rc = main()
    except BaseException as _exc:  # noqa: BLE001 - never emit unhandled traceback
        if IS_AGY_PROTOCOL:
            sys.stdout.write(json.dumps({"decision": "stop"}) + "\n")
            _rc = 0
        else:
            sys.stderr.write(f"NOMOS_STOP_GATE_FAIL_CLOSED: {type(_exc).__name__}\n")
            _rc = 2
    raise SystemExit(_rc)
