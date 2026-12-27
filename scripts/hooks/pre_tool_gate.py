#!/usr/bin/env python3
"""
Nomos-42 Bilingual Socketless PreToolUse Gate Hook (Antigravity protojson + Claude Code JSON).
- Fails closed (`exit 2`) on empty, TTY, malformed, or non-object stdin, engine import failures and internal exceptions (`AUD-08`).
- Enforces case-insensitive segment-bounded `IMMUTABLE_PROTECTED_PREFIXES`, `ScopedWriteLeaseFIM`, and post-edit reconstruction (`[F-01]`).
"""

from __future__ import annotations

import hashlib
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


def _deny(is_agy: bool, reason: str) -> int:
    if is_agy:
        sys.stdout.write(json.dumps({"decision": "deny", "reason": reason}) + "\n")
        return 0
    sys.stderr.write(reason + "\n")
    return 2


ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

try:
    from engine import ScanContext, scan_external_agent_handoff_json  # noqa: E402
    from engine.hook_shell_and_payload import (  # noqa: E402
        DATA_PROTECTED_PREFIXES,
        _extract_write_content,
        analyze_shell_command as _analyze_shell_command,
        extract_all_target_paths,
        is_python_mutator,
        reconstruct_post_edit_content,
        resolve_workspace_write_target,
        validate_config_or_edit_payload,
    )
    from engine.integrity_ledger import IMMUTABLE_PROTECTED_PREFIXES, PersistentWormLedgerFIM  # noqa: E402
    from engine.ledger_verify import LEASE_INVALID, is_immutable_protected_path  # noqa: E402
    from engine.policy_gate import PolicyGate  # noqa: E402
except BaseException as _import_exc:  # noqa: BLE001 - a broken engine must block, never allow (`AUD-08`)
    sys.stderr.write(f"NOMOS_PRE_TOOL_IMPORT_FAIL_CLOSED: {type(_import_exc).__name__}: {_import_exc}\n")
    sys.stdout.write(json.dumps({"decision": "deny", "reason": "NOMOS_PRE_TOOL_IMPORT_FAIL_CLOSED"}) + "\n")
    raise SystemExit(0 if IS_AGY_PROTOCOL else 2) from None

WRITE_TOOLS = {"write", "edit", "multiedit", "write_file", "edit_file", "notebookedit", "write_to_file", "replace_file_content", "multi_replace_file_content", "apply_patch"}


def is_protected_rel_path(rel_path: str) -> bool:
    return is_immutable_protected_path(rel_path, IMMUTABLE_PROTECTED_PREFIXES) or is_immutable_protected_path(rel_path, DATA_PROTECTED_PREFIXES)


def analyze_shell_command(text: str, cwds: set[str], depth: int = 0) -> tuple[bool, list[str]]:
    return _analyze_shell_command(text, cwds, depth, ROOT)


def _is_antigravity_payload(payload: dict[str, Any]) -> bool:
    return "toolCall" in payload or "conversationId" in payload


def _extract_payload(payload: dict[str, Any]) -> tuple[str, dict[str, Any], list[str], str, str]:
    if isinstance(payload.get("toolCall"), dict):
        tc = payload["toolCall"]
        tool = str(tc.get("name") or "unknown_tool")
        inp = tc.get("args") if isinstance(tc.get("args"), dict) else {}
    else:
        tool = str(payload.get("tool_name") or payload.get("tool") or "unknown_tool")
        inp = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else payload
    _ = inp.get("TargetFile")
    raw_paths = extract_all_target_paths(inp)
    cmd_text = str(inp.get("command") or inp.get("CommandLine") or "")
    return tool, inp, raw_paths, _extract_write_content(inp), cmd_text


def _allow(is_agy: bool) -> int:
    if is_agy:
        sys.stdout.write(json.dumps({"decision": "allow"}) + "\n")
    return 0


def _eval_gate_texts(
    ledger: PersistentWormLedgerFIM,
    payload: dict[str, Any],
    is_agy: bool,
    tool: str,
    rel_path: str,
    raw_content: str,
    texts: list[str],
) -> int | None:
    gate = PolicyGate(ROOT, ledger)
    profile = gate.get_active_profile()
    actor = str(payload.get("session_id") or payload.get("conversationId") or "hook:agent")
    for txt in texts:
        ctx = ScanContext(action_type="PRE_TOOL", tool_name=tool, target_path=rel_path, content_text=txt, actor_id=actor, governance_profile=profile)
        decision = gate.evaluate_context(ctx)
        if decision.allowed:
            continue
        if decision.requires_stepup:
            diff_sha = hashlib.sha256(f"{tool}|{rel_path}|{raw_content}".encode("utf-8")).hexdigest()
            approved_tkt = str(payload.get("stepup_ticket_id", ""))
            if (approved_tkt and ledger.is_ticket_approved(approved_tkt, diff_sha)) or ledger.is_diff_approved(diff_sha, decision.semantic_target):
                continue
            tkt = ledger.spool_stepup_ticket(decision.stepup_reason, diff_sha, decision.semantic_target)
            return _deny(is_agy, f"NOMOS_STEPUP_REQUIRED [{tkt}]: {decision.stepup_reason} — Approve via './nomos approve {tkt}' or './nomos ui'")
        msgs = "; ".join(f"{f.code}: {f.message}" for f in decision.findings if f.severity == "CRITICAL")
        return _deny(is_agy, f"NOMOS_CRITICAL_POLICY_BLOCK: {msgs}")
    return None


def main() -> int:
    raw_bytes = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1) if not sys.stdin.isatty() else b""
    if len(raw_bytes) > MAX_STDIN_BYTES:
        return _deny(IS_AGY_PROTOCOL, "NOMOS_HOOK_STDIN_OVERSIZED_FAIL_CLOSED")
    try:
        raw_stdin = raw_bytes.decode("utf-8").strip()
    except UnicodeDecodeError:
        return _deny(IS_AGY_PROTOCOL, "NOMOS_HOOK_STDIN_MALFORMED_FAIL_CLOSED")
    if not raw_stdin:
        return _deny(IS_AGY_PROTOCOL, "NOMOS_HOOK_STDIN_EMPTY_FAIL_CLOSED")
    try:
        payload = json.loads(raw_stdin)
    except (ValueError, RecursionError):
        return _deny(IS_AGY_PROTOCOL, "NOMOS_HOOK_STDIN_MALFORMED_FAIL_CLOSED")
    if not isinstance(payload, dict):
        return _deny(IS_AGY_PROTOCOL, "NOMOS_HOOK_STDIN_NOT_OBJECT_FAIL_CLOSED")

    is_agy = IS_AGY_PROTOCOL or _is_antigravity_payload(payload)
    try:
        tool, inp, raw_paths, content_text, cmd_text = _extract_payload(payload)
        if cmd_text:
            base = str(payload.get("cwd") or os.getcwd())
            cli, hits = analyze_shell_command(cmd_text, {os.path.realpath(base) if os.path.isdir(base) else str(ROOT)})
            if cli or is_python_mutator(cmd_text):
                return _deny(is_agy, "NOMOS_GOVERNANCE_CLI_HUMAN_TTY_ONLY: Governance CLI mutations require physical human TTY")
            if hits:
                return _deny(is_agy, f"NOMOS_WORM_PROTECTED_SHELL_TARGET_BLOCKED: {sorted(set(hits))[:5]}")

        ledger = PersistentWormLedgerFIM(ROOT)
        lease_state, lease_globs = ledger.get_active_lease_state()

        if tool.casefold() in WRITE_TOOLS:
            if not raw_paths:
                return _deny(is_agy, "NOMOS_WRITE_TARGET_UNRESOLVED_FAIL_CLOSED: write tool payload names no target path")
            if lease_state == LEASE_INVALID:
                return _deny(is_agy, "NOMOS_SCOPED_LEASE_INVALID_FAIL_CLOSED: active_write_lease.json is tampered, malformed or expired")
            for raw_p in raw_paths:
                rel_path, target_file, err = resolve_workspace_write_target(raw_p, ROOT)
                if err == "MISSING_WRITE_TARGET":
                    return _deny(is_agy, "NOMOS_WRITE_TARGET_UNRESOLVED_FAIL_CLOSED: write tool payload names no target path")
                if err.startswith("SYMLINK_WRITE_TARGET"):
                    return _deny(is_agy, f"NOMOS_SYMLINK_WRITE_TARGET_BLOCKED: {err}")
                if err.startswith("OUT_OF_WORKSPACE_WRITE_BLOCKED"):
                    if not os.path.isabs(raw_p.strip()):
                        return _deny(is_agy, f"NOMOS_OUT_OF_WORKSPACE_WRITE_BLOCKED: {err}")
                    rel_path, target_file = raw_p, None
                if is_protected_rel_path(rel_path):
                    return _deny(is_agy, f"NOMOS_WORM_PROTECTED_PATH_BLOCKED: {rel_path}")
                if lease_globs and not ledger._is_lease_permitted(rel_path, lease_globs):
                    return _deny(is_agy, f"NOMOS_SCOPED_LEASE_BLOCKED: '{rel_path}' outside active lease {lease_globs}")
                recon_text, recon_ok = reconstruct_post_edit_content(tool, inp, target_file, rel_path) if target_file is not None else (None, False)
                cfg_err = validate_config_or_edit_payload(tool, rel_path, content_text, recon_text, recon_ok)
                if cfg_err:
                    return _deny(is_agy, f"NOMOS_CRITICAL_POLICY_BLOCK: {cfg_err}")
                if rel_path.startswith("governance/audit_logs/") and rel_path.endswith(".json"):
                    intake_doc = recon_text if recon_text is not None else content_text
                    if intake_doc.strip():
                        try:
                            scan_external_agent_handoff_json(intake_doc)
                        except Exception as exc:
                            return _deny(is_agy, f"NOMOS_AUDIT_JSON_INTAKE_BLOCKED: {exc}")
                        continue
                texts = [content_text, recon_text] if (recon_text is not None and recon_text != content_text) else [content_text]
                verdict = _eval_gate_texts(ledger, payload, is_agy, tool, rel_path, content_text, texts)
                if verdict is not None:
                    return verdict
            return _allow(is_agy)

        rel_non_write = resolve_workspace_write_target(raw_paths[0], ROOT)[0] or raw_paths[0] if raw_paths else ""
        verdict = _eval_gate_texts(ledger, payload, is_agy, tool, rel_non_write, content_text, [content_text])
        return verdict if verdict is not None else _allow(is_agy)
    except BaseException as exc:  # noqa: BLE001 - fail closed on every internal error (`AUD-08`)
        return _deny(is_agy, f"NOMOS_PRE_TOOL_FAIL_CLOSED: {type(exc).__name__}: {exc}")


if __name__ == "__main__":
    try:
        _rc = main()
    except BaseException as _exc:  # noqa: BLE001 - e.g. undecodable stdin must still block
        _rc = _deny(IS_AGY_PROTOCOL, f"NOMOS_PRE_TOOL_FAIL_CLOSED: {type(_exc).__name__}")
    raise SystemExit(_rc)
