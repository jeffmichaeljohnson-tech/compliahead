"""
CompliAhead MCP 2025-03-26 Streamable-HTTP JSON-RPC 2.0 Router (`mcp_jsonrpc_router.py`).

Extracted from `remote_mcp_apps_server.py` (REFACTOR-01). Provides:
- JSON-RPC 2.0 envelope validation (`jsonrpc == "2.0"`, method/id/params typing, notifications).
- Pre-NFKC ASCII & confusable-homoglyph spoof rejection (`MCP_HOMOGLYPH_TOOL_SPOOF_BLOCKED`).
- `target_path` workspace-containment sandbox for `check_compliance_gaps`.
- `tools/call` parity across remote MCP Apps tools plus stdio `compliahead_*` and silent legacy `nomos_*` aliases.
- OAuth `mcp:write` scope enforcement for consequential writes (`apply_fixes`, `auto_restore`, `export_evidence`, `spool_stepup`).
- `OSError` / `PermissionError` / `ValueError` tool failures mapped to `isError: true` tool results.
- Read-only `verify_compliance_binder`, `check_brand_alignment` and `get_readiness_summary` (stdio aliases
  `compliahead_verify_binder`, `compliahead_brand_sync_check`, `compliahead_readiness_status`) run before any
  ledger access and never write; a refused binder request (`ok: false` with `errors`) is an `isError: true` result.
"""

from __future__ import annotations

import hashlib
import json
import unicodedata
from pathlib import Path
from typing import Any, Protocol

from apps.autopilot.binder_organizer import AutopilotOrganizer
from bootstrap.publish_gate import compute_project_tree_sha256, evaluate_project_publish_readiness
from bootstrap.release_decision import command_review, scope_reason, screen_tool_command
from bootstrap.questionnaire_wizard import ACCEPTED_CONFIRMATION_TOKENS, QUESTIONNAIRE_PHASES
from engine import ScanContext
from engine.exporters import EvidenceExporter
from engine.policy_gate import CONFORMITY_BANNERS
from platforms.agent_ecosystems.mcp_binder_io import resolve_active_profile_or_alert, validate_strict_args
from platforms.agent_ecosystems.mcp_studio_assets import (
    STUDIO_HTML, STUDIO_URL, brand_alignment_summary, get_mcp_apps_tools_spec, readiness_summary, verify_binder_payload,
)
from shields.brand_clearance import detect_confusable_homoglyphs, evaluate_brand_trademark_clearance

inferred_anger_or_yelling: bool = False

MCP_PROTOCOL_VERSION: str = "2025-03-26"
WRITE_SCOPE: str = "mcp:write"
BINDER_TOOL_NAMES: frozenset[str] = frozenset({"verify_compliance_binder", "compliahead_verify_binder"})
_EMPTY_TYPES: dict[str, type] = {}
_SCAN_SPEC: dict[str, Any] = {"required": frozenset({"content_text"}), "types": {"content_text": str, "target_path": str, "tool_name": str}, "max_lengths": {"tool_name": 128}}
_STATUS_SPEC: dict[str, Any] = {"types": {"auto_restore": bool}}
_AUTOPILOT_SPEC: dict[str, Any] = {"types": {"refresh": bool, "apply_fixes": bool, "verify_only": bool}}
_EXPORT_SPEC: dict[str, Any] = {"types": {"format": str}}
_STEPUP_SPEC: dict[str, Any] = {"types": {"action_summary": str, "diff_sha256": str, "diff_hash": str, "semantic_target": str}}
_REMOTE_TOOL_SPECS: dict[str, dict[str, Any]] = {
    "verify_compliance_binder": {"allow_extra": True}, "compliahead_verify_binder": {"allow_extra": True},
    "check_brand_alignment": {"types": _EMPTY_TYPES}, "compliahead_brand_sync_check": {"types": _EMPTY_TYPES},
    "get_readiness_summary": {"types": _EMPTY_TYPES}, "compliahead_readiness_status": {"types": _EMPTY_TYPES},
    "check_compliance_gaps": {"types": {"target_path": str}},
    "run_compliance_check": _SCAN_SPEC, "compliahead_scan_content": _SCAN_SPEC, "nomos_scan_content": _SCAN_SPEC,
    "start_compliance_questionnaire": {"types": _EMPTY_TYPES},
    "vet_brand_trademark_ipa": {"required": frozenset({"candidate_name"}), "types": {"candidate_name": str}},
    "verify_publish_readiness": {"types": {"target_command": str}},
    "compliahead_autopilot_binder": _AUTOPILOT_SPEC, "nomos_autopilot_binder": _AUTOPILOT_SPEC,
    "compliahead_status": _STATUS_SPEC, "nomos_status": _STATUS_SPEC,
    "compliahead_list_pending_tickets": {"types": _EMPTY_TYPES}, "nomos_list_pending_tickets": {"types": _EMPTY_TYPES},
    "compliahead_export_evidence": _EXPORT_SPEC, "nomos_export_evidence": _EXPORT_SPEC,
    "compliahead_spool_stepup": _STEPUP_SPEC, "nomos_spool_stepup": _STEPUP_SPEC,
}


class UnknownMcpToolError(Exception):
    """Raised when `tools/call` names a tool that is not registered."""


class _GatewayLike(Protocol):
    workspace_root: Path
    tokens: dict[str, Any]
    ledger: Any
    gate: Any


def _rpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _tool_result(req_id: Any, payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    text = json.dumps(payload, sort_keys=True, default=str)
    result = {"content": [{"type": "text", "text": text}], "isError": is_error}
    if not is_error and "policy_review" in payload:
        result["structuredContent"] = {"policy_review": payload["policy_review"]}
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _require_write_scope(scopes: frozenset[str] | None, action: str) -> None:
    if scopes is not None and WRITE_SCOPE not in scopes:
        raise PermissionError(f"INSUFFICIENT_SCOPE: mcp:write is required for {action}")


def _is_spoofed_tool_name(raw_name: str) -> bool:
    if not raw_name.isascii() or any(ord(c) < 33 or ord(c) == 127 for c in raw_name):
        return True
    if unicodedata.normalize("NFKC", raw_name) != raw_name:
        return True
    return bool(detect_confusable_homoglyphs(raw_name).get("is_confusable_homoglyph"))


def validate_jsonrpc_envelope(req: Any) -> dict[str, Any] | None:
    """Return a JSON-RPC `-32600 Invalid Request` error object, or `None` when the envelope is valid."""
    if not isinstance(req, dict):
        return _rpc_error(None, -32600, "Invalid Request: JSON object expected")
    raw_id = req.get("id")
    id_ok = raw_id is None or (isinstance(raw_id, (str, int)) and not isinstance(raw_id, bool))
    safe_id = raw_id if id_ok else None
    if req.get("jsonrpc") != "2.0":
        return _rpc_error(safe_id, -32600, "Invalid Request: jsonrpc must be exactly '2.0'")
    if not id_ok:
        return _rpc_error(None, -32600, "Invalid Request: id must be a string, integer, or null")
    method = req.get("method")
    if not isinstance(method, str) or not method or len(method) > 256:
        return _rpc_error(safe_id, -32600, "Invalid Request: method must be a non-empty string")
    if "params" in req and not isinstance(req.get("params"), (dict, list)):
        return _rpc_error(safe_id, -32600, "Invalid Request: params must be an object or array")
    return None


def is_jsonrpc_notification(req: dict[str, Any]) -> bool:
    """JSON-RPC 2.0 notifications omit `id`; MCP `notifications/*` methods never expect a response."""
    return "id" not in req or str(req.get("method", "")).startswith("notifications/")


def resolve_workspace_target(workspace_root: Path, raw_target: Any) -> Path:
    """Resolve `target_path` (symlinks followed) and require containment inside the workspace root."""
    root = Path(workspace_root).resolve()
    text = str(raw_target or "").strip()
    if not text or text == ".":
        return root
    if "\x00" in text or len(text) > 4096:
        raise ValueError("TARGET_PATH_INVALID")
    cand = Path(text)
    resolved = (cand if cand.is_absolute() else root / cand).resolve()
    if resolved != root and root not in resolved.parents:
        raise ValueError("TARGET_PATH_ESCAPES_WORKSPACE")
    if not resolved.is_dir():
        raise ValueError("TARGET_PATH_NOT_A_DIRECTORY")
    return resolved


def _scope_hold(root: Path, target: Path | None = None) -> dict[str, Any] | None:
    reason = scope_reason(root)
    if not reason and target is not None and target != root:
        reason = scope_reason(target)
    if reason:
        return {"ready": False, "status": reason, "readiness_score_pct": None, "tree_sha256": None,
                "blocking_reasons": [reason], "remediations": ["Review project folders in Setup."]}
    return None


def _run_tool(gw: _GatewayLike, name: str, args: dict[str, Any], ui_uri: str, scopes: frozenset[str] | None) -> dict[str, Any]:
    if name in BINDER_TOOL_NAMES:
        return verify_binder_payload(gw.workspace_root, args)
    if name in ("check_brand_alignment", "compliahead_brand_sync_check"):
        return brand_alignment_summary()
    if name in ("get_readiness_summary", "compliahead_readiness_status"):
        from bootstrap.policy_review import agent_summary
        return dict(readiness_summary(gw.workspace_root), policy_review=agent_summary(gw.workspace_root))
    if name in ("verify_publish_readiness", "check_compliance_gaps"):
        if hold := _scope_hold(gw.workspace_root):
            return hold
    if name == "check_compliance_gaps":
        target = resolve_workspace_target(gw.workspace_root, args.get("target_path", ""))
        if hold := _scope_hold(gw.workspace_root, target):
            return hold
        readiness = evaluate_project_publish_readiness(target)
        if hold := _scope_hold(gw.workspace_root, target):
            return hold
        alerts = gw.ledger.verify_and_self_heal(auto_restore=False, fast_path=True)
        if hold := _scope_hold(gw.workspace_root, target):
            return hold
        is_ready = bool(readiness.get("allowed", False)) and not alerts
        return {
            "status": "PASSED" if is_ready else "GAPS_DETECTED", "ready": is_ready,
            "target_path": target.relative_to(Path(gw.workspace_root).resolve()).as_posix() or ".",
            "readiness_score_pct": readiness.get("readiness_score_pct", 0.0),
            "tree_sha256": compute_project_tree_sha256(target),
            "blocking_reasons": list(readiness.get("blocking_reasons", [])),
            "remediations": list(readiness.get("remediations", [])), "fim_alerts": alerts,
            "stage2_local_lock_uri": "compliahead://bootstrap", "zk_bridge_endpoint": "/zk/envelope",
        }
    if name in ("run_compliance_check", "compliahead_scan_content", "nomos_scan_content"):
        tool_label = str(args.get("tool_name") or name)[:128]  # schema maxLength; the stdio server truncates the same way
        ctx = ScanContext(action_type="MCP_REMOTE_SCAN", tool_name=tool_label, target_path=str(args.get("target_path", "")), content_text=str(args.get("content_text", "")), governance_profile="" if gw.gate.charter_path.exists() or gw.gate.charter_path.is_symlink() else "shield")
        dec = gw.gate.evaluate_context(ctx)
        outcome = {"allowed": dec.allowed, "requires_stepup": dec.requires_stepup, "profile": dec.profile,
                   "conformity": dec.conformity_banner, "findings": [f.__dict__ for f in dec.findings]}
        return screen_tool_command(gw.workspace_root, tool_label, ctx.content_text, outcome)
    if name == "start_compliance_questionnaire":
        return {
            "author": "Jeffrey Michael Johnson", "founder_covenant": "95/5 Human-AI Compliance Covenant",
            "onboarding_slides_url": STUDIO_URL, "onboarding_slide_count": 6,
            "completion_preview_download": "/api/autopilot/binder.zip",
            "phases": list(QUESTIONNAIRE_PHASES), "accepted_tokens": sorted(ACCEPTED_CONFIRMATION_TOKENS),
            "interactive_studio_resource": ui_uri,
            "stage2_local_lock_uri": "compliahead://bootstrap", "zk_bridge_endpoint": "/zk/envelope",
        }
    if name == "vet_brand_trademark_ipa":
        cand = str(args.get("candidate_name", ""))
        clearance = evaluate_brand_trademark_clearance({"package.json": json.dumps({"name": cand})})
        return {"candidate_name": cand, "cleared": clearance.get("cleared", False), "engine_mode": clearance.get("engine_mode", "pure_stdlib"), "findings": clearance.get("findings", [])}
    if name == "verify_publish_readiness":
        readiness = command_review(gw.workspace_root, args.get("target_command", "git push"))
        if hold := _scope_hold(gw.workspace_root):
            return hold
        checked = readiness.get("is_publishing_command") is True
        return {"ready": checked and readiness["allowed"], "status": readiness["status"],
                "readiness_score_pct": readiness.get("readiness_score_pct"),
                "tree_sha256": compute_project_tree_sha256(gw.workspace_root) if checked else None,
                "blocking_reasons": readiness["blocking_reasons"], "remediations": readiness.get("remediations", [])}
    if name in ("compliahead_autopilot_binder", "nomos_autopilot_binder"):
        org = AutopilotOrganizer.from_saved_state(gw.workspace_root)
        if args.get("apply_fixes", False):
            _require_write_scope(scopes, "apply_fixes=true")
            return org.apply_staged_autofixes()
        return org.build_full_audit_binder() if args.get("refresh", False) else org.get_cached_or_build_summary()
    if name in ("compliahead_status", "nomos_status"):
        auto_restore = args.get("auto_restore", False)
        if auto_restore:
            _require_write_scope(scopes, "auto_restore=true")
        alerts = gw.ledger.verify_and_self_heal(auto_restore=auto_restore)
        prof = resolve_active_profile_or_alert(gw.gate, alerts)
        return {"profile": prof, "conformity": CONFORMITY_BANNERS[prof], "alerts": alerts, "active_lease": gw.ledger.get_active_lease_globs()}
    if name in ("compliahead_list_pending_tickets", "nomos_list_pending_tickets"):
        return {"pending_tickets": gw.ledger.list_pending_tickets()}
    if name in ("compliahead_export_evidence", "nomos_export_evidence"):
        _require_write_scope(scopes, "compliahead_export_evidence")
        from mcp.nomos_mcp_server import normalize_assessment_metadata
        return normalize_assessment_metadata(EvidenceExporter(gw.workspace_root).export_artifact(str(args.get("format", "oscal"))))
    if name in ("compliahead_spool_stepup", "nomos_spool_stepup"):
        _require_write_scope(scopes, "compliahead_spool_stepup")
        summary = str(args.get("action_summary", "Consequential MCP action"))[:256]
        target = str(args.get("semantic_target", "consequential-action"))[:128]
        diff_sha = str(args.get("diff_sha256") or args.get("diff_hash") or "").strip() or hashlib.sha256(f"{summary}|{target}".encode("utf-8")).hexdigest()
        tkt_id = gw.ledger.spool_stepup_ticket(summary, diff_sha, target)
        return {"status": "SPOOLED", "ticket_id": tkt_id, "semantic_target": target}
    raise UnknownMcpToolError(name)


def dispatch_mcp_jsonrpc(gw: _GatewayLike, req: Any, *, granted_scopes: frozenset[str] | None = None) -> dict[str, Any] | None:
    """Handle one MCP 2025-03-26 JSON-RPC 2.0 message. `granted_scopes=None` means trusted local caller."""
    invalid = validate_jsonrpc_envelope(req)
    if invalid is not None:
        return invalid
    if is_jsonrpc_notification(req):
        return None
    req_id, method = req.get("id"), str(req.get("method", ""))
    params = req.get("params") if isinstance(req.get("params"), dict) else {}
    ui_uri = str(gw.tokens.get("mcp_ui_resource_uri", "ui://compliahead/compliance-studio"))
    if method == "initialize":
        info = {"name": str(gw.tokens.get("codename", "CompliAhead")), "version": "23.16.2", "title": str(gw.tokens.get("store_title", "CompliAhead"))}
        return {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": MCP_PROTOCOL_VERSION, "capabilities": {"tools": {}, "resources": {}}, "serverInfo": info}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "resources/list":
        res_meta = {"uri": ui_uri, "name": "CompliAhead Compliance Studio", "mimeType": "text/html+skybridge", "description": "Interactive inline compliance studio & gap scorecard widget."}
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": [res_meta]}}
    if method == "resources/read":
        target_uri = str(params.get("uri", ""))
        if target_uri == ui_uri:
            return {"jsonrpc": "2.0", "id": req_id, "result": {"contents": [{"uri": ui_uri, "mimeType": "text/html+skybridge", "text": STUDIO_HTML}]}}
        return _rpc_error(req_id, -32602, f"Resource not found: {target_uri}")
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": get_mcp_apps_tools_spec(ui_uri)}}
    if method == "tools/call":
        if not isinstance(params.get("name"), str):
            return _rpc_error(req_id, -32602, "Invalid params: tool name must be a string")
        raw_tname = params["name"]
        if raw_tname and _is_spoofed_tool_name(raw_tname):
            return _rpc_error(req_id, -32602, f"MCP_HOMOGLYPH_TOOL_SPOOF_BLOCKED: Non-ASCII homoglyph tool name rejected ({raw_tname!r})")
        spec = _REMOTE_TOOL_SPECS.get(raw_tname)
        if spec is None:
            return _rpc_error(req_id, -32601, f"Unknown tool: {raw_tname}")
        args, param_err = validate_strict_args(params, **spec)
        if args is None:
            return _rpc_error(req_id, -32602, param_err)
        try:
            payload = _run_tool(gw, raw_tname, args, ui_uri, granted_scopes)
        except UnknownMcpToolError:
            return _rpc_error(req_id, -32601, f"Unknown tool: {raw_tname}")
        except PermissionError as exc:
            msg = f"WORKSPACE_IO_ERROR: {type(exc).__name__}" if exc.filename is not None else str(exc)
            return _tool_result(req_id, {"error": type(exc).__name__, "message": msg}, is_error=True)
        except OSError as exc:
            return _tool_result(req_id, {"error": type(exc).__name__, "message": f"WORKSPACE_IO_ERROR: {type(exc).__name__}"}, is_error=True)
        except (ValueError, TypeError, RecursionError) as exc:
            return _tool_result(req_id, {"error": type(exc).__name__, "message": str(exc)}, is_error=True)
        if not isinstance(payload, dict):
            payload = {"result": payload}
        return _tool_result(req_id, payload, is_error=raw_tname in BINDER_TOOL_NAMES and payload.get("ok") is False)
    return _rpc_error(req_id, -32601, f"Method not found: {method}")
