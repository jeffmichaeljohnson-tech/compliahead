#!/usr/bin/env python3
"""
CompliAhead Pure-Stdio Model Context Protocol (MCP) JSON-RPC 2.0 Server (0 Sockets — RF-HYB-01).
Public entrypoint: `mcp/compliahead_mcp_server.py`. Tools are advertised as `compliahead_*`; legacy `nomos_*`
names are still accepted by `tools/call` and are not advertised.
Exposes deterministic governance & 24/7 Autopilot tools over stdin/stdout with OpenAI/MCP
safety annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`, `idempotentHint`).
`compliahead_status` is not read-only: constructing the WORM ledger creates `.nomos42_data` when absent. The
`READ_ONLY_TOOLS` run before any ledger is constructed and never write to disk.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import unicodedata
from pathlib import Path
from typing import Any, BinaryIO, Iterator

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.autopilot.binder_organizer import AutopilotOrganizer  # noqa: E402
from bootstrap.brand_loader import load_brand_tokens  # noqa: E402
from engine import ScanContext, __version__  # noqa: E402
from engine.exporters import EvidenceExporter  # noqa: E402
from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
from engine.policy_gate import CONFORMITY_BANNERS, PolicyGate  # noqa: E402
from platforms.agent_ecosystems.mcp_binder_io import normalize_assessment_metadata, unbootstrapped_status, verify_binder_request  # noqa: E402
from platforms.agent_ecosystems.mcp_studio_assets import (  # noqa: E402
    BINDER_ZIP_INPUT_SCHEMA, EMPTY_INPUT_SCHEMA, brand_alignment_summary, readiness_summary,
)

inferred_anger_or_yelling: bool = False
MAX_STDIO_LINE_BYTES = 1_048_576
MAX_TOOL_LABEL_CHARS = 128  # same limit as the remote `run_compliance_check.tool_name`
WORKSPACE_UNRESOLVED = "WORKSPACE_UNRESOLVED: the current directory no longer exists; set COMPLIAHEAD_ROOT to a workspace directory"

MCP_TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "compliahead_status",
        "description": "CompliAhead: Verify compliance gaps, WORM SQLite ledger, RFC 6962 Merkle root, active profile, and scoped write lease.",
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
        "inputSchema": {"type": "object", "properties": {"auto_restore": {"type": "boolean"}}, "additionalProperties": False},
    },
    {
        "name": "compliahead_scan_content",
        "description": "CompliAhead: Run compliance check across code/prompts for 20 surfaces (S1..S20) and CORE-VALUES v2.0 invariants.",
        # Not read-only: PolicyGate builds the WORM ledger, which creates `.nomos42_data` when absent (same reason as status).
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "content_text": {"type": "string"},
                "target_path": {"type": "string"},
                "tool_name": {"type": "string", "maxLength": MAX_TOOL_LABEL_CHARS},
            },
            "required": ["content_text"],
            "additionalProperties": False,
        },
    },
    {
        "name": "compliahead_export_evidence",
        "description": "CompliAhead: Export anchor-bound compliance check artifacts (oscal, spdx, eu-annex4, eu-art73, gdpr-ropa, gdpr-art33).",
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
        "inputSchema": {"type": "object", "properties": {"format": {"type": "string"}}, "required": ["format"], "additionalProperties": False},
    },
    {
        "name": "compliahead_list_pending_tickets",
        "description": "CompliAhead: Check compliance gaps and list pending consequential step-up approval tickets in stepup_approval_spool.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "compliahead_spool_stepup",
        "description": "CompliAhead: Spool a consequential step-up approval ticket in the WORM ledger.",
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": False, "idempotentHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "action_summary": {"type": "string"},
                "diff_sha256": {"type": "string"},
                "semantic_target": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "compliahead_autopilot_binder",
        "description": "CompliAhead: Inspect or synthesize the 24/7 Audit Binder (GDPR RoPA, SPDX 3.0.1 AI-SBOM, ISO 42001 SoA, EU AI Act Annex IV, NIST OSCAL) and staged auto-fixes.",
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {"refresh": {"type": "boolean"}, "apply_fixes": {"type": "boolean"}},
            "additionalProperties": False,
        },
    },
    {
        "name": "compliahead_verify_binder",
        "description": "CompliAhead: Verify an audit binder .zip pack or JSON (per-file SHA-256, WORM chain binding, clause sections, pinned ES256 signature). Read-only; Conformity: NOT CLAIMED.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
        "inputSchema": BINDER_ZIP_INPUT_SCHEMA,
    },
    {
        "name": "compliahead_brand_sync_check",
        "description": "CompliAhead: Check that every distribution and discovery manifest matches governance/brand_tokens.json. Read-only.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
        "inputSchema": EMPTY_INPUT_SCHEMA,
    },
    {
        "name": "compliahead_readiness_status",
        "description": "Read cached review counts, monitoring status and next steps alongside the requirements lock, enrolled ES256 authority key and MCP registry name. Read-only. Check the intended release separately.",
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
        "inputSchema": EMPTY_INPUT_SCHEMA,
    },
]
READ_ONLY_TOOLS: frozenset[str] = frozenset({"compliahead_verify_binder", "compliahead_brand_sync_check", "compliahead_readiness_status"})


DEFAULT_TITLE = "CompliAhead — AI Compliance, Gaps & ISO 42001 Check"


def server_info() -> dict[str, str]:
    """`serverInfo` from this install's brand tokens, never from the workspace being scanned; `version` is the package version."""
    tokens = load_brand_tokens(ROOT)

    def text(key: str, default: str) -> str:
        value = tokens.get(key)
        return value.strip() if isinstance(value, str) and value.strip() else default

    return {"name": text("slug", "compliahead"), "version": text("version", __version__), "title": text("store_title", DEFAULT_TITLE)}


def _check_tool_name_homoglyph(name: str) -> str:
    if not name.isascii() or any(ord(c) < 33 or ord(c) == 127 for c in name):
        raise PermissionError(f"MCP_HOMOGLYPH_TOOL_SPOOF_BLOCKED: {name!r}")
    norm = unicodedata.normalize("NFKC", name)
    if norm != name or not norm.isascii():
        raise PermissionError(f"MCP_HOMOGLYPH_TOOL_SPOOF_BLOCKED: {name!r}")
    return norm


def iter_bounded_stdio_lines(stream: BinaryIO, max_bytes: int = MAX_STDIO_LINE_BYTES) -> Iterator[bytes | None]:
    """Yield newline-framed messages, yielding `None` once per line longer than `max_bytes`."""
    while True:
        chunk = stream.readline(max_bytes + 1)
        if not chunk:
            return
        if len(chunk) > max_bytes and not chunk.endswith(b"\n"):
            while chunk and not chunk.endswith(b"\n"):
                chunk = stream.readline(65_536)
            yield None
            continue
        yield chunk


def _run_read_only_tool(t_name: str, args: dict[str, Any], root: Path) -> dict[str, Any]:
    """Dispatch `READ_ONLY_TOOLS` without constructing `PersistentWormLedgerFIM` (no `.nomos42_data` is created)."""
    if t_name == "compliahead_verify_binder":
        return verify_binder_request(root, args)
    if t_name == "compliahead_brand_sync_check":
        return brand_alignment_summary(ROOT)
    from bootstrap.policy_review import agent_summary
    return dict(readiness_summary(root), policy_review=agent_summary(root))


def _tool_result(payload: Any, *, is_error: bool) -> dict[str, Any]:
    result = {"content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}], "isError": is_error}
    if not is_error and isinstance(payload, dict) and "policy_review" in payload:
        result["structuredContent"] = {"policy_review": payload["policy_review"]}
    return result


_SCAN_CONTENT_ALLOWED_KEYS = frozenset({"content_text", "target_path", "tool_name"})


def _validate_scan_content_args(raw_args: Any) -> tuple[dict[str, str] | None, str]:
    """Fail closed when `compliahead_scan_content` receives invalid params (mirrors inputSchema)."""
    if not isinstance(raw_args, dict):
        return None, "Invalid params: arguments must be an object with required string field 'content_text'"
    extra = sorted(k for k in raw_args if k not in _SCAN_CONTENT_ALLOWED_KEYS)
    if extra:
        return None, f"Invalid params: unexpected argument(s) {extra}"
    if "content_text" not in raw_args or not isinstance(raw_args["content_text"], str):
        return None, "Invalid params: required string field 'content_text' is missing or invalid"
    for opt in ("target_path", "tool_name"):
        if opt in raw_args and not isinstance(raw_args[opt], str):
            return None, f"Invalid params: optional field '{opt}' must be a string"
    return raw_args, ""


def handle_jsonrpc_request(req: Any, workspace_root: Path | None = None) -> dict[str, Any] | None:
    """Pure function handling a single JSON-RPC 2.0 request (unit-testable in memory)."""
    if not isinstance(req, dict) or ("jsonrpc" in req and req.get("jsonrpc") != "2.0"):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
    req_id = req.get("id")
    if req_id is not None and (isinstance(req_id, bool) or not isinstance(req_id, (str, int))):  # as the remote router's envelope check
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: id must be a string, integer, or null"}}
    try:
        root = Path(workspace_root or default_workspace_root()).resolve()
    except FileNotFoundError:  # installed package and the current directory was removed: never fall back to `site-packages/`
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": WORKSPACE_UNRESOLVED}}
    method = str(req.get("method", ""))
    params = req.get("params") if isinstance(req.get("params"), dict) else {}

    if method.startswith("notifications/"):
        return None

    try:
        if method == "initialize":
            result: Any = {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}}, "serverInfo": server_info()}
        elif method == "tools/list":
            result = {"tools": MCP_TOOLS_SPEC}
        elif method == "tools/call":
            try:
                t_name = _check_tool_name_homoglyph(str(params.get("name", "")))
            except PermissionError as exc:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(exc)}}
            args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            if t_name in READ_ONLY_TOOLS:
                payload = _run_read_only_tool(t_name, args, root)
                refused = t_name == "compliahead_verify_binder" and payload.get("ok") is False  # a refused binder request is a tool error
                return {"jsonrpc": "2.0", "id": req_id, "result": _tool_result(payload, is_error=refused)}
            if t_name in ("compliahead_list_pending_tickets", "nomos_list_pending_tickets") and not os.path.lexists(Path(os.path.realpath(root)) / ".nomos42_data"):
                # No data directory means an empty spool; listing it must not create one.
                return {"jsonrpc": "2.0", "id": req_id, "result": _tool_result({"pending_tickets": []}, is_error=False)}
            if t_name in ("compliahead_status", "nomos_status") and (bare := unbootstrapped_status(root)) is not None:
                return {"jsonrpc": "2.0", "id": req_id, "result": _tool_result(bare, is_error=False)}  # no charter: report, never build a ledger
            ledger = PersistentWormLedgerFIM(root)
            gate = PolicyGate(root, ledger)

            if t_name in ("compliahead_status", "nomos_status"):
                alerts = ledger.verify_and_self_heal(auto_restore=bool(args.get("auto_restore", False)))
                try:
                    prof = gate.get_active_profile()
                except (PermissionError, ValueError) as exc:
                    alerts.append(f"CHARTER_VERIFICATION_FAILED:{exc}")
                    prof = "shield"
                payload = {"profile": prof, "conformity": CONFORMITY_BANNERS[prof], "alerts": alerts, "active_lease": ledger.get_active_lease_globs()}
            elif t_name in ("compliahead_scan_content", "nomos_scan_content"):
                valid_args, param_err = _validate_scan_content_args(params.get("arguments"))
                if valid_args is None:
                    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": param_err}}
                dec = gate.evaluate_context(
                    ScanContext(
                        action_type="MCP_CALL",
                        tool_name=valid_args.get("tool_name", "mcp_scan")[:MAX_TOOL_LABEL_CHARS],
                        target_path=valid_args.get("target_path", ""),
                        content_text=valid_args["content_text"],
                    )
                )
                payload = {
                    "allowed": dec.allowed,
                    "requires_stepup": dec.requires_stepup,
                    "profile": dec.profile,
                    "conformity": dec.conformity_banner,
                    "findings": [f.__dict__ for f in dec.findings],
                }
                from bootstrap.release_decision import screen_tool_command
                payload = screen_tool_command(root, valid_args.get("tool_name", ""), valid_args["content_text"], payload)
            elif t_name in ("compliahead_export_evidence", "nomos_export_evidence"):
                exporter = EvidenceExporter(root)
                payload = normalize_assessment_metadata(exporter.export_artifact(str(args.get("format", "oscal"))))
            elif t_name in ("compliahead_list_pending_tickets", "nomos_list_pending_tickets"):
                payload = {"pending_tickets": ledger.list_pending_tickets()}
            elif t_name in ("compliahead_spool_stepup", "nomos_spool_stepup"):
                summary = str(args.get("action_summary", "Consequential MCP action"))[:256]
                target = str(args.get("semantic_target", "consequential-action"))[:128]
                diff_sha = str(args.get("diff_sha256", "")).strip() or hashlib.sha256(f"{summary}|{target}".encode("utf-8")).hexdigest()
                tkt_id = ledger.spool_stepup_ticket(summary, diff_sha, target)
                payload = {"status": "SPOOLED", "ticket_id": tkt_id, "semantic_target": target}
            elif t_name in ("compliahead_autopilot_binder", "nomos_autopilot_binder"):
                org = AutopilotOrganizer.from_saved_state(root)
                if bool(args.get("apply_fixes", False)):
                    payload = org.apply_staged_autofixes()
                elif bool(args.get("refresh", False)):
                    payload = org.build_full_audit_binder()
                else:
                    payload = org.get_cached_or_build_summary()
            else:
                raise ValueError(f"Unknown MCP tool: {t_name}")

            result = _tool_result(payload, is_error=False)
        elif method == "ping":
            result = {}
        else:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
        return {"jsonrpc": "2.0", "id": req_id, "result": result}
    except OSError as exc:
        if method == "tools/call":
            failure = {"content": [{"type": "text", "text": f"WORKSPACE_IO_ERROR: {type(exc).__name__}"}], "isError": True}
            return {"jsonrpc": "2.0", "id": req_id, "result": failure}
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(exc)}}
    except Exception as exc:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(exc)}}


def package_root_is_installed(package_root: Path = ROOT) -> bool:
    """True for an installed wheel (`site-packages` / `dist-packages`) or any tree without the governance core values file."""
    parts = Path(package_root).parts
    return "site-packages" in parts or "dist-packages" in parts or not (Path(package_root) / "governance" / "CORE-VALUES-MASTER.md").is_file()


def default_workspace_root(package_root: Path = ROOT) -> Path:
    """The checkout itself, or the current directory for an installed package, so `.nomos42_data` never lands in `site-packages/`."""
    return Path.cwd().resolve() if package_root_is_installed(package_root) else Path(package_root)


def _resolve_active_workspace() -> Path:
    for env_key in ("COMPLIAHEAD_ROOT", "COMPLIAHEAD_WORKSPACE_ROOT", "NOMOS_WORKSPACE_ROOT"):
        raw = os.environ.get(env_key, "").strip()
        if raw and "\x00" not in raw:
            cand = Path(raw)
            if cand.is_dir() and not cand.is_symlink():
                return cand.resolve()
    return default_workspace_root()


def main() -> int:
    os.umask(0o077)
    try:
        active_ws = _resolve_active_workspace()
    except FileNotFoundError:
        sys.stderr.write(WORKSPACE_UNRESOLVED + "\n")
        return 2
    from bootstrap.editor_status import EditorSession
    session = EditorSession(active_ws, os.environ.get("COMPLIAHEAD_BRIDGE_NAME"))
    try:
        return _serve(active_ws, session)
    finally:
        session.close()


def _serve(active_ws: Path, session: Any) -> int:
    for line in iter_bounded_stdio_lines(sys.stdin.buffer):
        if line is None:
            resp: dict[str, Any] | None = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Request line exceeds 1 MiB"}}
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue
        if not line.strip():
            continue
        req = None
        try:
            req = json.loads(line)
        except (ValueError, RecursionError):  # a deeply nested line used to end the server with RecursionError
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        else:
            resp = handle_jsonrpc_request(req, active_ws)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            session.observe(req, resp)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
