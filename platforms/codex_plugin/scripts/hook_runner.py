#!/usr/bin/env python3
"""Codex hooks for cached binder status, opted-in sync and pre-tool checks."""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import re
import shlex
import sys
from pathlib import Path
from typing import Any

inferred_anger_or_yelling: bool = False
MAX_HOOK_STDIN_BYTES = 262_144
EXPECTED_VERSION = "23.16.2"
FILE_WRITE_TOOLS = frozenset({
    "write", "edit", "multiedit", "notebookedit", "write_file", "edit_file",
    "write_to_file", "replace_file_content", "multi_replace_file_content", "apply_patch",
})
STANDALONE_PUBLISH = re.compile(
    r"(?<![\w.-])(?:youtube-upload|tiktok-uploader|yt-upload|social-upload|reels-upload|"
    r"vercel|git\s+(?:[^;&|\n]+?\s+)?(?:push|send-pack)|gh\s+release|"
    r"docker\s+(?:image\s+)?push|docker\s+buildx\s+build\s+[^;&|]*--push|"
    r"(?:npm|pnpm|yarn|bun|poetry|uv|flit|cargo)\s+(?:[^;&|\n]+?\s+)?publish|"
    r"(?:vsce|ovsx)(?:@[\w.+~-]+|\.(?:exe|cmd|ps1))?\s+(?:-[^;&|\n]*?[ \t])?publish|"
    r"twine\s+upload|wrangler|netlify|"
    r"supabase\s+(?:db\s+push|functions\s+deploy))(?![\w.-])", re.IGNORECASE,
)


def _bootstrap_sys_path() -> Path:
    while sys.path and sys.path[0] in ("", "."):
        sys.path.pop(0)
    os.umask(0o077)
    here = Path(__file__).resolve()
    for anc in here.parents:
        if (anc / "engine" / "policy_gate.py").is_file() and not anc.is_symlink():
            if str(anc) not in sys.path:
                sys.path.insert(0, str(anc))
            return anc
    return Path.cwd().resolve()


def _read_hook_stdin() -> tuple[dict[str, Any], str]:
    """Return `(payload, error_code)`; the caller decides whether an error fails closed."""
    if sys.stdin is None or sys.stdin.isatty():
        return {}, "EMPTY_HOOK_STDIN"
    raw = sys.stdin.read(MAX_HOOK_STDIN_BYTES + 1)
    if len(raw) > MAX_HOOK_STDIN_BYTES:
        return {}, "OVERSIZED_HOOK_STDIN"
    if not raw.strip():
        return {}, "EMPTY_HOOK_STDIN"
    try:
        parsed = json.loads(raw)
    except ValueError:
        return {}, "MALFORMED_HOOK_STDIN"
    return (parsed, "") if isinstance(parsed, dict) else ({}, "NON_OBJECT_HOOK_STDIN")


def _block(reason: str) -> tuple[int, dict[str, Any]]:
    return 2, {"continue": False, "decision": "block", "reason": reason}


def _normalize_command(tool_input: dict[str, Any]) -> str:
    values = [tool_input[key] for key in ("command", "CommandLine", "cmd", "Cmd") if tool_input.get(key)]
    if len(values) > 1 or (values and not isinstance(values[0], (str, list, tuple))):
        raise ValueError("Ambiguous command input")
    raw = values[0] if values else ""
    if isinstance(raw, (list, tuple)):
        return shlex.join(str(part) for part in raw)
    return str(raw)


def _standalone_publishing(command: str) -> bool:
    try:
        detector = importlib.import_module("bootstrap.publish_command_detector")
    except ModuleNotFoundError:
        try:
            command = " ".join(shlex.split(command))
        except ValueError:
            pass
        return bool(STANDALONE_PUBLISH.search(command))
    return detector.detect_publishing_command(command)[0]


def _evaluate_policy_texts(
    ws_real: Path,
    ledger: Any,
    payload: dict[str, Any],
    tool_name: str,
    rel_path: str,
    raw_content: str,
    texts: list[str],
) -> tuple[int, dict[str, Any]] | None:
    eng_mod = importlib.import_module("engine")
    gate_mod = importlib.import_module("engine.policy_gate")
    ledger_mod = importlib.import_module("engine.integrity_ledger")
    gate = gate_mod.PolicyGate(ws_real, ledger if ledger is not None else object())
    profile = gate.get_active_profile() if os.path.lexists(gate.charter_path) else "shield"
    actor = str(payload.get("session_id") or payload.get("conversationId") or "codex:hook")
    for txt in texts:
        ctx = eng_mod.ScanContext(action_type="PRE_TOOL", tool_name=tool_name, target_path=rel_path, content_text=txt, actor_id=actor, governance_profile=profile)
        decision = gate.evaluate_context(ctx)
        if decision.allowed:
            continue
        crit = [f"{f.code}: {f.message}" for f in decision.findings if f.severity == "CRITICAL"]
        if crit:
            return _block(f"CompliAhead Pre-Tool Gate blocked policy violation: {'; '.join(crit)}")
        if not decision.requires_stepup:
            return _block("CompliAhead policy check declined this action.")
        if decision.requires_stepup:
            real_ledger = ledger if ledger is not None else ledger_mod.PersistentWormLedgerFIM(ws_real)
            diff_sha = hashlib.sha256(f"{tool_name}|{rel_path}|{raw_content}".encode("utf-8")).hexdigest()
            tkt = str(payload.get("stepup_ticket_id", ""))
            if (tkt and real_ledger.is_ticket_approved(tkt, diff_sha)) or real_ledger.is_diff_approved(diff_sha, decision.semantic_target):
                continue
            spooled = real_ledger.spool_stepup_ticket(decision.stepup_reason, diff_sha, decision.semantic_target)
            return _block(f"CompliAhead Pre-Tool Gate requires step-up [{spooled}]: {decision.stepup_reason}")
    return None


def _evaluate_pre_tool(payload: dict[str, Any], ws_arg: Path, pub_mod: Any) -> tuple[int, dict[str, Any]]:
    hsp = importlib.import_module("engine.hook_shell_and_payload")
    ledger_mod = importlib.import_module("engine.integrity_ledger")
    verify_mod = importlib.import_module("engine.ledger_verify")
    ws_real = Path(os.path.realpath(ws_arg))
    tool_name = str(payload.get("tool_name") or payload.get("tool") or "")
    tool_in = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
    has_ledger = os.path.lexists(ws_real / ".nomos42_data")
    ledger = ledger_mod.PersistentWormLedgerFIM(ws_real) if has_ledger else None

    cmd = _normalize_command(tool_in)
    if cmd:
        base_cwd = str(payload.get("cwd") or ws_real)
        cli, hits = hsp.analyze_shell_command(cmd, {os.path.realpath(base_cwd) if os.path.isdir(base_cwd) else str(ws_real)}, workspace_root=ws_real)
        if cli or hsp.is_python_mutator(cmd):
            return _block("CompliAhead Pre-Tool Gate blocked shell command: NOMOS_GOVERNANCE_CLI_HUMAN_TTY_ONLY")
        if hits:
            return _block(f"CompliAhead Pre-Tool Gate blocked shell command: NOMOS_WORM_PROTECTED_SHELL_TARGET_BLOCKED:{sorted(set(hits))[:5]}")
        verdict = pub_mod.command_review(ws_real, cmd)
        if not verdict.get("allowed", False):
            return _block("CompliAhead Pre-Publish Gate blocked unverified release: " + ", ".join(verdict.get("blocking_reasons", [])[:3]))

    if tool_name.casefold() in FILE_WRITE_TOOLS:
        raw_paths = hsp.extract_all_target_paths(tool_in)
        if not raw_paths:
            return _block("CompliAhead Pre-Tool Gate blocked write: MISSING_WRITE_TARGET")
        lease_state, lease_globs = ledger.get_active_lease_state() if ledger is not None else ("ABSENT", [])
        if lease_state == verify_mod.LEASE_INVALID:
            return _block("CompliAhead Pre-Tool Gate blocked write: NOMOS_SCOPED_LEASE_INVALID_FAIL_CLOSED")
        raw_content = hsp._extract_write_content(tool_in)
        for raw_p in raw_paths:
            rel_p, target_file, err = hsp.resolve_workspace_write_target(raw_p, ws_arg)
            if err:
                return _block(f"CompliAhead Pre-Tool Gate blocked write: {err}")
            if verify_mod.is_immutable_protected_path(rel_p, ledger_mod.IMMUTABLE_PROTECTED_PREFIXES) or verify_mod.is_immutable_protected_path(rel_p, hsp.DATA_PROTECTED_PREFIXES):
                return _block(f"CompliAhead Pre-Tool Gate blocked write: PROTECTED_PATH_REQUIRES_STEPUP:{rel_p.casefold()}")
            if lease_globs and ledger is not None and not ledger._is_lease_permitted(rel_p, lease_globs):
                return _block(f"CompliAhead Pre-Tool Gate blocked write: NOMOS_SCOPED_LEASE_BLOCKED:{rel_p}")
            recon_text, recon_ok = hsp.reconstruct_post_edit_content(tool_name, tool_in, target_file, rel_p)
            cfg_err = hsp.validate_config_or_edit_payload(tool_name, rel_p, raw_content, recon_text, recon_ok)
            if cfg_err:
                return _block(f"CompliAhead Pre-Tool Gate blocked write: {cfg_err}")
            texts = [raw_content, recon_text] if (recon_text is not None and recon_text != raw_content) else [raw_content]
            blocked = _evaluate_policy_texts(ws_real, ledger, payload, tool_name, rel_p, raw_content, texts)
            if blocked is not None:
                return blocked
    if cmd:
        blocked = _evaluate_policy_texts(ws_real, ledger, payload, tool_name or "Bash", "", cmd, [cmd])
        if blocked is not None:
            return blocked
    return 0, {"continue": True}


def run_hook_event(event_name: str, payload: dict[str, Any], workspace_root: Path | None = None) -> tuple[int, dict[str, Any]]:
    ws_arg = workspace_root or Path(str(payload.get("cwd") or Path.cwd()))
    ws = ws_arg.resolve()
    unavailable = {"continue": True, "status": "STANDALONE_PLUGIN_AWAITING_LOCAL_RUNTIME",
                   "guidance": f"Install CompliAhead {EXPECTED_VERSION} in the plugin's Python environment and reconnect."}
    try:
        state, version = importlib.import_module("bootstrap.runtime_status").installation()
    except ModuleNotFoundError as missing:
        if missing.name not in (None, "bootstrap", "bootstrap.runtime_status"):
            return _block("Runtime components could not be loaded. Check the local installation.")
        state, version = ("incomplete" if missing.name == "bootstrap.runtime_status" else "missing"), None
    except Exception:
        return _block("Runtime check failed. Check the local installation.")
    if state != "available" or version != EXPECTED_VERSION:
        unavailable["runtime"] = state if state != "available" else "mismatch"
        if event_name == "pre-tool":
            try:
                tool_in = payload.get("tool_input")
                if state != "missing" or (isinstance(tool_in, dict) and _standalone_publishing(_normalize_command(tool_in))):
                    return _block("CompliAhead runtime unavailable. This action is on hold. " + unavailable["guidance"])
            except Exception:
                return _block("CompliAhead could not check this command.")
        if event_name in ("post-tool", "stop"):
            unavailable["binder_synced"] = False
        return 0, unavailable
    if event_name == "pre-tool":
        try:
            pub_mod = importlib.import_module("bootstrap.release_decision")
            importlib.import_module("bootstrap.publish_gate")
            return _evaluate_pre_tool(payload, ws_arg, pub_mod)
        except BaseException as exc:  # noqa: BLE001 - fail closed on tampered charter or internal error
            return _block(f"CompliAhead Pre-Tool Gate failed closed: {type(exc).__name__}")

    if event_name not in ("session-start", "post-tool", "stop"):
        return 0, {"continue": True}
    try:
        org_mod = importlib.import_module("apps.autopilot.binder_organizer")
        svc_mod = importlib.import_module("apps.autopilot.os_service")
    except ModuleNotFoundError:
        if event_name != "session-start":
            unavailable["binder_synced"] = False
        return 0, unavailable

    svc = svc_mod.get_autopilot_service_state(ws)
    installed = svc.get("installed") is True
    if event_name in ("post-tool", "stop"):
        if not installed or not svc.get("watched_roots"):
            return 0, {"continue": True, "binder_synced": False}
        organizer = org_mod.AutopilotOrganizer.from_saved_state(ws)
        expected_roots = [str(ws)] if organizer.watch_scope == "all_files" else [
            str(ws / folder) for folder in organizer.selected_folders
        ]
        if organizer.watch_scope != svc.get("watch_scope") or expected_roots != svc["watched_roots"]:
            return 0, {"continue": True, "binder_synced": False}
        summary = organizer.build_full_audit_binder()
        return 0, {"continue": True, "binder_synced": summary["status"] in ("PARTIAL", "SCAN_COMPLETE")}

    summary = org_mod.AutopilotOrganizer.from_saved_state(ws).cached_summary()
    return 0, {
        "continue": True,
        "status": summary["status"],
        "service_installed": installed,
        "onboarding_url": "http://localhost:8432/onboarding",
        "binder_items_ready": len(summary.get("binder_deliverables", [])),
    }


def main(argv: list[str] | None = None) -> int:
    _bootstrap_sys_path()
    args = list(sys.argv[1:] if argv is None else argv)
    ev_name = args[0].strip().lower() if args else "session-start"
    payload, stdin_error = _read_hook_stdin()
    if ev_name == "pre-tool" and stdin_error:
        _, blocked = _block(f"CompliAhead Pre-Tool Gate failed closed: {stdin_error}")
        sys.stdout.write(json.dumps(blocked, sort_keys=True) + "\n")
        return 2
    code, resp = run_hook_event(ev_name, payload)
    sys.stdout.write(json.dumps(resp, sort_keys=True) + "\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
