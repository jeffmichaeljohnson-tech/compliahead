"""CompliAhead MCP Apps Studio HTML (SHA-256 hash-pinned CSP), tool descriptors, OpenAPI 3.1, and discovery docs."""

from __future__ import annotations

import base64
import functools
import hashlib
import json
import os  # noqa: F401 - re-exported for test patch targets
from typing import Any

from platforms.agent_ecosystems.mcp_confined_io import (  # noqa: F401 - re-exported for callers
    CONFORMITY_NOT_CLAIMED,
    ENROLLED_AUTHORITY_PUB_REL,
    INSTALL_ROOT,
    KEY_ID_RE,
    MAX_AUTHORITY_PUB_BYTES,
    MAX_BINDER_DECODED_BYTES,
    MAX_BINDER_ENTRIES,
    MAX_BINDER_FILE_BYTES,
    MAX_PATH_CHARS,
    READINESS_FILES,
    _open_confined,
    _read_authority_pub,
    _strict_json,
    _utf8_ok,
    brand_alignment_summary,
    pack_binder_entries,
    read_confined_json_bytes,
    readiness_summary,
    verify_binder_payload,
)

inferred_anger_or_yelling: bool = False

BINDER_INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "binder_path": {"type": "string", "maxLength": MAX_PATH_CHARS, "description": "Workspace-relative path to a regular, non-symlink .json binder document (<= 16 MiB)"},
        "binder_json": {"type": "object", "description": 'Binder document: {"entries": {"<zip member name>": "<base64 member bytes>"}}'},
        "expected_key_id": {"type": "string", "pattern": "^[0-9a-f]{32}$", "description": "Pinned ES256 signer key_id (32 lowercase hex)"},
        "authority_pub_path": {"type": "string", "maxLength": MAX_PATH_CHARS, "description": "Workspace-relative path to a regular, non-symlink .json ES256 public key"},
    },
}
MAX_BINDER_ZIP_B64_CHARS: int = 4 * 1024 * 1024
BINDER_ZIP_INPUT_SCHEMA: dict[str, Any] = {
    **BINDER_INPUT_SCHEMA,
    "properties": {
        **BINDER_INPUT_SCHEMA["properties"],
        "binder_path": {"type": "string", "maxLength": MAX_PATH_CHARS, "description": "Workspace-relative path to a regular, non-symlink .zip auditor pack or .json binder document (<= 16 MiB)"},
        "binder_json": {"type": ["object", "string"], "description": 'Binder document (object or JSON text): {"entries": {"<zip member name>": "<base64 member bytes>"}}'},
        "binder_zip_b64": {"type": "string", "maxLength": MAX_BINDER_ZIP_B64_CHARS, "description": "Base64 auditor pack .zip bytes (MCP stdio requests stop at 1 MiB per line)"},
        "authority_pub": {"type": ["object", "string"], "description": "ES256 public key {alg, qx, qy, key_id} as an object or JSON text"},
    },
}
EMPTY_INPUT_SCHEMA: dict[str, Any] = {"type": "object", "properties": {}, "additionalProperties": False}
OPENAI_APPS_CHALLENGE_TOKEN: str = "openai-verification-token-compliahead-2026"
STUDIO_URL: str = "http://localhost:8432/"

_STUDIO_CSS: str = """\
body {
  background: #070708;
  color: #f5f5f7;
  font-family: Inter, -apple-system, BlinkMacSystemFont, sans-serif;
  padding: 1.25rem;
  margin: 0;
  letter-spacing: -0.011em;
}
.card {
  background: #111113;
  border: 1px solid rgba(255, 255, 255, 0.075);
  border-radius: 12px;
  padding: 1rem;
  margin-bottom: 1rem;
}
.tag {
  display: inline-block;
  padding: .2rem .5rem;
  border-radius: 6px;
  font-weight: 600;
  font-size: .8rem;
  background: #1c1c21;
  color: #b4b4be;
}
.lock-uri {
  color: #b4b4be;
  font-family: 'JetBrains Mono', ui-monospace, monospace;
  text-decoration: none;
  margin-left: .5rem;
}
.actions {
  display: flex;
  flex-wrap: wrap;
  gap: .5rem;
  margin-top: .75rem;
}
.btn {
  background: #1c1c21;
  color: #f5f5f7;
  border: none;
  padding: .55rem .9rem;
  border-radius: 8px;
  font-weight: 600;
  cursor: pointer;
}
.btn:hover { background: #26262c; }
.btn-primary { background: #f2f2f4; color: #09090b; }
#diagResult {
  margin-top: 1rem;
  white-space: pre-wrap;
  font-family: 'JetBrains Mono', ui-monospace, monospace;
  font-size: .8rem;
  color: #b4b4be;
}"""

_STUDIO_JS: str = (
    "(function () {\n"
    "  var out = document.getElementById('diagResult');\n"
    "  var seq = 1;\n"
    "  var emb = window.parent && window.parent !== window;\n"
    "  var allow = [window.location.origin, 'https://chatgpt.com', 'https://chat.openai.com', 'https://claude.ai'];\n"
    "  var origin = window.location.origin;\n"
    "  if (document.referrer) {\n"
    "    try {\n"
    "      var ref = new URL(document.referrer).origin;\n"
    "      if (allow.indexOf(ref) !== -1) origin = ref;\n"
    "    } catch (_) {}\n"
    "  }\n"
    "  function callTool(name) {\n"
    "    if (emb) {\n"
    "      window.parent.postMessage({jsonrpc: '2.0', id: ++seq, method: 'tools/call', params: {name: name, arguments: {}}}, origin);\n"
    "      out.textContent = 'Requested ' + name + ' via host bridge. Conformity: NOT CLAIMED';\n"
    "    } else {\n"
    "      out.textContent = 'This page runs no checks. Call the ' + name + ' tool from your MCP client for live results. Conformity: NOT CLAIMED';\n"
    "    }\n"
    "  }\n"
    "  window.addEventListener('message', function (ev) {\n"
    "    if (emb && ev.source === window.parent && ev.origin===origin && allow.indexOf(ev.origin)!==-1 && ev.data && ev.data.jsonrpc === '2.0') {\n"
    "      out.textContent = JSON.stringify(ev.data, null, 2);\n"
    "    }\n"
    "  });\n"
    "  if (emb) window.parent.postMessage({jsonrpc: '2.0', id: 1, method: 'ui/initialize', params: {protocolVersion: '2025-03-26', clientInfo: {name: 'compliahead-studio-widget', version: '23.16.2'}}}, origin);\n"
    "  document.getElementById('chkBtn').addEventListener('click', function () { callTool('check_compliance_gaps'); });\n"
    "  document.querySelectorAll('[data-mcp-tool]').forEach(function (b) {\n"
    "    b.addEventListener('click', function () { callTool(b.getAttribute('data-mcp-tool')); });\n"
    "  });\n"
    "})();"
)

_STYLE_HASH_B64: str = base64.b64encode(hashlib.sha256(_STUDIO_CSS.encode("utf-8")).digest()).decode("ascii")
_SCRIPT_HASH_B64: str = base64.b64encode(hashlib.sha256(_STUDIO_JS.encode("utf-8")).digest()).decode("ascii")
STUDIO_CSP: str = (
    f"default-src 'self'; script-src 'self' 'sha256-{_SCRIPT_HASH_B64}'; "
    f"style-src 'self' 'sha256-{_STYLE_HASH_B64}'; object-src 'none'; frame-ancestors 'none'"
)
API_CSP: str = "default-src 'none'; frame-ancestors 'none'"

_STUDIO_FRAMEWORKS: tuple[tuple[str, str], ...] = (
    ("ISO 42001", "Statement of Applicability and AIMS controls"),
    ("EU AI Act", "High-risk diagnostics and prEN 18286 QMS"),
    ("GDPR", "Art. 17 envelope-encrypted key-shredding and Art. 30 RoPA"),
    ("NIST AI RMF", "GOVERN, MAP, MEASURE and MANAGE (72 subcategories)"),
    ("C2PA / ISCC", "Provenance tracking"),
)
STUDIO_HTML: str = (
    f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>CompliAhead Compliance Studio</title><style>{_STUDIO_CSS}</style></head><body>'
    '<h2>CompliAhead Studio</h2><p>AI compliance gap diagnostics</p><p class="tag">Conformity: NOT CLAIMED</p>'
    '<div class="card"><h3>Frameworks the checks cover</h3><p>A capability list, not an assessment result.</p>'
    + "".join(f'<p><span class="tag">{name}</span> {text}</p>' for name, text in _STUDIO_FRAMEWORKS)
    + '<p><span class="tag">Stage-2 Local Lock</span><a class="lock-uri" href="compliahead://bootstrap">compliahead://bootstrap</a></p></div>'
    '<div class="actions"><button id="chkBtn" class="btn btn-primary">How to run gap diagnostics</button>'
    '<button type="button" class="btn" data-mcp-tool="get_readiness_summary">Readiness summary</button>'
    '<button type="button" class="btn" data-mcp-tool="check_brand_alignment">Brand alignment</button></div>'
    f'<div id="diagResult"></div><script>{_STUDIO_JS}</script></body></html>'
)


def _obj_schema(props: dict[str, Any], req: tuple[str, ...] = ()) -> dict[str, Any]:
    out: dict[str, Any] = {"type": "object", "properties": props, "additionalProperties": False}
    if req:
        out["required"] = list(req)
    return out


def _ui_meta(ui_uri: str, sec: list[dict[str, Any]]) -> dict[str, Any]:
    return {"openai/outputTemplate": ui_uri, "ui": {"resourceUri": ui_uri}, "securitySchemes": sec}


def get_mcp_apps_tools_spec(ui_uri: str) -> list[dict[str, Any]]:
    """Build OpenAI Apps SDK & MCP 2025-03-26 tool descriptors with full safety annotations."""
    sec_read = [{"type": "oauth2", "scopes": ["mcp:read"]}]
    sec_rw = [{"type": "oauth2", "scopes": ["mcp:read", "mcp:write"]}]
    ro_ann = {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True}
    rw_ann = {**ro_ann, "readOnlyHint": False}
    read_meta = {"securitySchemes": sec_read}
    s = {"type": "string"}
    ui_meta = _ui_meta(ui_uri, sec_read)
    rows = (
        ("check_compliance_gaps", "Runs live repo recon + readiness/publish gap check across all statutory standards.", ro_ann, ui_meta, _obj_schema({"target_path": s})),
        ("run_compliance_check", "Scans code/prompt/manifest text across all 20 compliance surfaces (PolicyGate).", ro_ann, read_meta, _obj_schema({"content_text": s, "target_path": s, "tool_name": {"type": "string", "maxLength": 128, "description": "Optional originating tool identifier"}}, ("content_text",))),
        ("start_compliance_questionnaire", f"Returns the 6-slide CompliAhead v1.0 onboarding flow (Slide 6: completion preview + GET /api/autopilot/binder.zip) at {STUDIO_URL}, the 6-phase discovery questionnaire, and the optional Founder's beliefs modes by Jeffrey Michael Johnson.", ro_ann, ui_meta, _obj_schema({})),
        ("vet_brand_trademark_ipa", "Runs offline 21-feature IPA phonetic & homoglyph Class 9/42 pre-check on candidate app/brand names (not legal clearance).", ro_ann, read_meta, _obj_schema({"candidate_name": s}, ("candidate_name",))),
        ("verify_publish_readiness", "Evaluates 7-gate publishing readiness for a target command (git push, vercel --prod, npm publish, etc.).", ro_ann, read_meta, _obj_schema({"target_command": s})),
        ("compliahead_autopilot_binder", "Synthesizes or retrieves the live 24/7 Audit Binder (GDPR RoPA, SPDX 3.0.1 AI-SBOM, ISO 42001 SoA, EU AI Act Annex IV, NIST OSCAL) and staged auto-fixes.", rw_ann, _ui_meta(ui_uri, sec_rw), _obj_schema({"refresh": {"type": "boolean"}, "apply_fixes": {"type": "boolean"}})),
        ("verify_compliance_binder", "Read-only binder check: per-file SHA-256, WORM chain binding, clause section presence and pinned ES256 signature. Conformity: NOT CLAIMED.", ro_ann, read_meta, BINDER_INPUT_SCHEMA),
        ("check_brand_alignment", "Read-only check that every distribution and discovery manifest matches governance/brand_tokens.json.", ro_ann, read_meta, EMPTY_INPUT_SCHEMA),
        ("get_readiness_summary", "Read-only summary of the requirements lock, enrolled ES256 authority key and MCP registry name. Conformity: NOT CLAIMED.", ro_ann, read_meta, EMPTY_INPUT_SCHEMA),
    )
    tools = [{"name": n, "description": d, "annotations": a, "_meta": m, "inputSchema": sc} for n, d, a, m, sc in rows]
    return json.loads(json.dumps(tools))


REMOTE_MCP_TOOL_NAMES: tuple[str, ...] = tuple(t["name"] for t in get_mcp_apps_tools_spec("ui://compliahead/compliance-studio"))
OPENAPI_DESCRIPTION: str = (
    "The /v1 operations run on the owner-started loopback REST gateway (rest_openapi_gateway.py). The remote MCP "
    "server serves only GET /v1/openapi.json; its other /v1 paths return 404. The /v1/telegram-* Mini App "
    "routes use CSRF and Telegram initData instead of Bearer auth and are not listed. Conformity: NOT CLAIMED."
)
OPENAPI_SERVERS: tuple[dict[str, str], ...] = (
    {"url": "https://compliahead.org", "description": "Placeholder for an owner-run TLS tunnel to the loopback REST gateway"},
)
EXPORT_FORMATS: tuple[str, ...] = ("oscal", "spdx", "eu-annex4", "eu-art73", "gdpr-ropa", "gdpr-art33")
_REQUEST_SCHEMAS: dict[str, Any] = {
    "ScanRequest": {
        "type": "object",
        "required": ["content_text"],
        "properties": {
            "action_type": {"type": "string", "default": "REST_OPENAPI_SCAN"},
            "tool_name": {"type": "string", "default": "rest_client"},
            "target_path": {"type": "string", "default": ""},
            "content_text": {"type": "string"},
            "delegation_depth": {"type": "integer", "default": 0},
            "metadata": {"type": "object", "additionalProperties": True},
        },
    },
    "StepUpRequest": {
        "type": "object",
        "required": ["action_summary", "diff_sha256", "semantic_target"],
        "properties": {k: {"type": "string"} for k in ("action_summary", "diff_sha256", "semantic_target")},
    },
    "VerifyBinderRequest": {**BINDER_ZIP_INPUT_SCHEMA, "description": "Exactly one of binder_path, binder_json or binder_zip_b64."},
}
V1_OPERATIONS: tuple[tuple[str, str, str, str, bool, str, str], ...] = (
    ("/v1/health", "get", "getGatewayHealth", "Gateway liveness and version; reads no ledger state.", False, "", ""),
    ("/v1/openapi.json", "get", "getOpenApiDocument", "This OpenAPI 3.1 document.", False, "", ""),
    ("/v1/compliance-check", "post", "runComplianceCheck", "Scan code, prompts, tool calls or manifests across S1-S20 (same handler as /v1/scan).", True, "400 413", "ScanRequest"),
    ("/v1/audit-trail", "get", "getAuditTrail", "Read-only WORM checkpoint chain status and pending step-up tickets.", True, "", ""),
    ("/v1/brand-sync", "get", "getBrandSyncStatus", "Read-only brand surface alignment check.", True, "", ""),
    ("/v1/readiness-status", "get", "getReadinessStatus", "Read-only requirements lock, authority key and MCP registry summary.", True, "", ""),
    ("/v1/verify-binder", "post", "verifyComplianceBinder", "Verify a .zip auditor pack or binder JSON document (application/json, <= 4 MiB body).", True, "400 413 415", "VerifyBinderRequest"),
    ("/v1/status", "get", "getNomosLedgerStatus", "WORM ledger drift alerts, active governance profile and conformity banner.", True, "", ""),
    ("/v1/scan", "post", "evaluateNomosPolicyScan", "Scan code, prompts, tool calls or publishing payloads across S1-S20.", True, "400 413", "ScanRequest"),
    ("/v1/stepup", "post", "spoolHumanStepUpTicket", "Spool a consequential action ticket requiring human approval.", True, "400 413", "StepUpRequest"),
    ("/v1/export", "get", "exportComplianceEvidence", "Export anchor-bound OSCAL, SPDX 3.0.1, EU Annex IV, Art. 73 or GDPR evidence.", True, "400", ""),
)
_RESPONSE_TEXT: dict[str, str] = {
    "200": "OK",
    "400": "Invalid request",
    "401": "Missing or invalid Bearer token",
    "415": "Content-Type must be application/json",
    "413": "Request body exceeds the size limit (4 MiB for /v1/verify-binder with a valid Bearer token, 256 KiB otherwise)",
}


def build_openapi_v1_spec() -> dict[str, Any]:
    """OpenAPI 3.1 document with a `paths` object keyed by route."""
    paths: dict[str, Any] = {}
    for route, method, op_id, summary, bearer, extra, body in V1_OPERATIONS:
        codes = ("200", *(("401",) if bearer else ()), *extra.split())
        op: dict[str, Any] = {
            "operationId": op_id,
            "summary": summary,
            "security": [{"BearerAuth": []}] if bearer else [],
            "responses": {c: {"description": _RESPONSE_TEXT[c]} for c in codes},
        }
        if body:
            op["requestBody"] = {"required": True, "content": {"application/json": {"schema": {"$ref": f"#/components/schemas/{body}"}}}}
            op["x-openai-isConsequential"] = op_id == "spoolHumanStepUpTicket"
        paths.setdefault(route, {})[method] = op
    paths["/v1/export"]["get"]["parameters"] = [
        {"name": "format", "in": "query", "required": False, "schema": {"type": "string", "enum": list(EXPORT_FORMATS), "default": "oscal"}}
    ]
    doc = {
        "openapi": "3.1.0",
        "info": {"title": "CompliAhead Local Sovereign Gateway", "version": "23.16.2", "description": OPENAPI_DESCRIPTION},
        "servers": list(OPENAPI_SERVERS),
        "paths": paths,
        "components": {"securitySchemes": {"BearerAuth": {"type": "http", "scheme": "bearer"}}, "schemas": _REQUEST_SCHEMAS},
    }
    return json.loads(json.dumps(doc))


PRIVACY_NOTICE_TEXT: str = (
    "CompliAhead privacy notice\n\nCompliAhead is local-first. It contains no telemetry or analytics code.\n"
    "Compliance checks, the WORM ledger and audit binders are stored in the workspace on your machine.\n"
    "Outbound network requests are made only by the features that need them: RFC 3161 timestamping, trademark docket lookups, "
    "statutory update feeds and the companion relay client.\n"
    "The remote MCP server keeps OAuth clients, codes and tokens in process memory; they are discarded when the process stops.\n"
    "The zero-knowledge relay holds client-encrypted envelopes in process memory.\n"
    "Telegram Mini App approvals verify the signed initData, which includes your Telegram user ID; only a digest of it is kept, "
    "in process memory, to refuse replays.\n"
    "Contact: compliance@compliahead.org\n\nConformity: NOT CLAIMED\n"
)
TERMS_OF_SERVICE_TEXT: str = (
    "CompliAhead terms of use\n\nCompliAhead provides local deterministic software governance tooling, including "
    "artificial intelligence compliance checks and evidence packaging.\n"
    "Conformity: NOT CLAIMED. Outputs do not constitute legal advice or regulatory certification.\n"
    "Licensed under Apache-2.0 except as detailed in THIRD_PARTY_NOTICES.md.\n"
    "Contact: compliance@compliahead.org\n"
)


@functools.lru_cache(maxsize=1)
def logo_png_bytes() -> bytes:
    """Deterministic 64x64 shield PNG."""
    from platforms.browser_extension.build_manifests import render_deterministic_shield_png

    return render_deterministic_shield_png(64)


def public_discovery_document(route: str) -> tuple[str, bytes] | None:
    """`(content_type, body)` for unauthenticated discovery routes, else `None`."""
    if route == "/v1/openapi.json":
        return ("application/json", json.dumps(build_openapi_v1_spec(), sort_keys=True).encode("utf-8"))
    if route == "/assets/logo.png":
        return ("image/png", logo_png_bytes())
    if route == "/legal/privacy":
        return ("text/plain; charset=utf-8", PRIVACY_NOTICE_TEXT.encode("utf-8"))
    if route == "/legal/terms":
        return ("text/plain; charset=utf-8", TERMS_OF_SERVICE_TEXT.encode("utf-8"))
    return None
