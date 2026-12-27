"""CompliAhead MCP Apps Studio HTML (SHA-256 hash-pinned CSP), the remote MCP tool descriptors, and the read-only payloads shared
by the stdio server, the remote router and the REST gateway: binder verification, brand alignment, readiness summary, the
OpenAPI 3.1 `/v1` document and the public discovery documents (`/v1/openapi.json`, `/assets/logo.png`, `/legal/privacy`).
None of them writes to disk."""

from __future__ import annotations

import base64, binascii, errno, functools, hashlib, io, json, os, re, stat, zipfile  # noqa: E401
from pathlib import Path
from typing import Any

inferred_anger_or_yelling: bool = False

INSTALL_ROOT: Path = Path(__file__).resolve().parents[2]
CONFORMITY_NOT_CLAIMED: str = "NOT CLAIMED"
MAX_BINDER_FILE_BYTES: int = 16 * 1024 * 1024
MAX_AUTHORITY_PUB_BYTES: int = 65_536
MAX_PATH_CHARS: int = 4096
MAX_BINDER_ENTRIES: int = 64  # equals apps.autopilot.binder_verifier.MAX_ZIP_ENTRIES
MAX_BINDER_DECODED_BYTES: int = 32 * 1024 * 1024  # equals binder_verifier.MAX_ZIP_TOTAL_BYTES
KEY_ID_RE = re.compile(r"^[0-9a-f]{32}$")
READINESS_FILES: dict[str, str] = {"requirements_lock": "governance/REQUIREMENTS_LOCK.json", "authority_pub": "governance/fim_authority_pub.json",
                                   "mcp_registry": "platforms/mcp_registry/server.json"}
ENROLLED_AUTHORITY_PUB_REL: str = ".nomos42_data/anchors/fim_authority_pub.json"  # where `enroll_authority` writes it
BINDER_INPUT_SCHEMA: dict[str, Any] = {
    "type": "object", "additionalProperties": False, "properties": {
        "binder_path": {"type": "string", "maxLength": MAX_PATH_CHARS, "description": "Workspace-relative path to a regular, non-symlink .json binder document (<= 16 MiB)"},
        "binder_json": {"type": "object", "description": 'Binder document: {"entries": {"<zip member name>": "<base64 member bytes>"}}'},
        "expected_key_id": {"type": "string", "pattern": "^[0-9a-f]{32}$", "description": "Pinned ES256 signer key_id (32 lowercase hex)"},
        "authority_pub_path": {"type": "string", "maxLength": MAX_PATH_CHARS, "description": "Workspace-relative path to a regular, non-symlink .json ES256 public key"},
    },
}
MAX_BINDER_ZIP_B64_CHARS: int = 4 * 1024 * 1024  # stdio frames stop at 1 MiB per line; REST `/v1/verify-binder` reads <= 4 MiB
# stdio `compliahead_verify_binder` and REST `VerifyBinderRequest`; the remote `verify_compliance_binder` keeps `BINDER_INPUT_SCHEMA`.
BINDER_ZIP_INPUT_SCHEMA: dict[str, Any] = {**BINDER_INPUT_SCHEMA, "properties": {
    **BINDER_INPUT_SCHEMA["properties"],
    "binder_path": {"type": "string", "maxLength": MAX_PATH_CHARS, "description": "Workspace-relative path to a regular, non-symlink .zip auditor pack or .json binder document (<= 16 MiB)"},
    "binder_json": {"type": ["object", "string"], "description": 'Binder document (object or JSON text): {"entries": {"<zip member name>": "<base64 member bytes>"}}'},
    "binder_zip_b64": {"type": "string", "maxLength": MAX_BINDER_ZIP_B64_CHARS, "description": "Base64 auditor pack .zip bytes (MCP stdio requests stop at 1 MiB per line)"},
    "authority_pub": {"type": ["object", "string"], "description": "ES256 public key {alg, qx, qy, key_id} as an object or JSON text"}}}
EMPTY_INPUT_SCHEMA: dict[str, Any] = {"type": "object", "properties": {}, "additionalProperties": False}


def _utf8_ok(text: str) -> bool:
    return text.encode("utf-8", "replace").decode("utf-8") == text  # False for lone surrogates


def _open_confined(base: Path, rel_parts: tuple[str, ...]) -> int:
    """Open `base/<parts>` without following symlinks or directory junctions along any component."""
    if os.name == "nt" or not hasattr(os, "O_DIRECTORY"):
        cur, is_junc = base, getattr(os.path, "isjunction", lambda _p: False)
        for part in rel_parts[:-1]:
            cur = cur / part; st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode) or is_junc(cur): raise OSError(errno.ELOOP, "symlink or junction", str(cur))
            if not stat.S_ISDIR(st.st_mode): raise OSError(errno.ENOTDIR, "not a directory", str(cur))
        leaf = cur / rel_parts[-1]; lst = os.lstat(leaf)
        if stat.S_ISLNK(lst.st_mode) or is_junc(leaf): raise OSError(errno.ELOOP, "symlink", str(leaf))
        if stat.S_ISDIR(lst.st_mode): raise OSError(errno.EISDIR, "is a directory", str(leaf))
        fd = os.open(leaf, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        try:
            fst = os.fstat(fd)
            if (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino): raise OSError(errno.ELOOP, "replaced during open", str(leaf))
        except BaseException:
            os.close(fd); raise
        return fd
    nofollow, dir_flag = getattr(os, "O_NOFOLLOW", 0), os.O_DIRECTORY
    fd = os.open(base, os.O_RDONLY | dir_flag)
    try:
        for part in rel_parts[:-1]:
            nxt = os.open(part, os.O_RDONLY | dir_flag | nofollow, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return os.open(rel_parts[-1], os.O_RDONLY | nofollow | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0), dir_fd=fd)
    finally:
        os.close(fd)


def read_confined_json_bytes(workspace_root: Path, raw_path: Any, *, max_bytes: int, suffixes: tuple[str, ...] = (".json",)) -> bytes:
    """Read a regular, non-symlink, single-link file (suffix in `suffixes`) inside the workspace. Raises `ValueError` with a stable code."""
    if not isinstance(raw_path, str) or not raw_path.strip() or "\x00" in raw_path or len(raw_path) > MAX_PATH_CHARS or not _utf8_ok(raw_path):
        raise ValueError("PATH_INVALID")
    base, cand = Path(os.path.realpath(workspace_root)), Path(raw_path.strip())
    if ".." in cand.parts:
        raise ValueError("PATH_TRAVERSAL_REJECTED")
    full = Path(os.path.normpath(cand if cand.is_absolute() else base / cand))
    if base not in full.parents:
        raise ValueError("PATH_ESCAPES_WORKSPACE")
    if os.path.realpath(full) != str(full):
        raise ValueError("PATH_SYMLINK_REJECTED")
    if full.suffix.lower() not in suffixes:
        raise ValueError("PATH_NOT_JSON")  # stable code for every refused suffix
    try:
        fd = _open_confined(base, full.relative_to(base).parts)
    except FileNotFoundError:
        raise ValueError("PATH_NOT_FOUND") from None
    except OSError as exc:  # a symlinked component gives ELOOP (ENOTDIR for a parent on macOS); a file used as a parent gives ENOTDIR
        codes = {errno.ELOOP: "PATH_SYMLINK_REJECTED", errno.ENOTDIR: "PATH_COMPONENT_NOT_A_DIRECTORY", errno.EISDIR: "PATH_NOT_SINGLE_LINK_REGULAR_FILE"}
        raise ValueError(codes.get(exc.errno, f"PATH_UNREADABLE:{type(exc).__name__}")) from None
    try:  # check the descriptor before wrapping it: `os.fdopen` raises on a directory and would leak `fd`
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError("PATH_NOT_SINGLE_LINK_REGULAR_FILE")
        if st.st_size > max_bytes:
            raise ValueError("FILE_EXCEEDS_SIZE_LIMIT")
        fh = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    with fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("FILE_EXCEEDS_SIZE_LIMIT")
    return data


def _strict_json(raw: bytes) -> Any:
    """The verifier's own strict loader (UTF-8 only, no NaN/Infinity); every parse failure maps to one stable code."""
    from apps.autopilot.binder_verifier import _load_json
    try:
        return _load_json(raw)
    except ValueError:  # includes UnicodeDecodeError, JSONDecodeError, nesting and the int-digit limit
        raise ValueError("JSON_UNPARSEABLE") from None


def pack_binder_entries(doc: Any) -> bytes:
    """Pack `{"entries": {name: base64}}` into an in-memory STORED ZIP for `verify_binder_zip`; names are refused, never rewritten."""
    entries = doc.get("entries") if isinstance(doc, dict) else None
    if not isinstance(entries, dict) or not entries:
        raise ValueError("BINDER_JSON_ENTRIES_OBJECT_REQUIRED")
    if len(entries) > MAX_BINDER_ENTRIES:
        raise ValueError("BINDER_JSON_TOO_MANY_ENTRIES")
    buf, total = io.BytesIO(), 0
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        for name, value in sorted(entries.items()):
            if not name or len(name) > 512 or not _utf8_ok(name) or name.startswith("/") or name.endswith("/") or any(c in name for c in "\\\x00") or ".." in name.split("/"):
                raise ValueError("BINDER_JSON_ENTRY_NAME_REJECTED")
            if not isinstance(value, str):
                raise ValueError("BINDER_JSON_ENTRY_MUST_BE_BASE64_STRING")
            try:
                data = base64.b64decode(value, validate=True)
            except (binascii.Error, ValueError):
                raise ValueError("BINDER_JSON_ENTRY_BASE64_INVALID") from None
            total += len(data)
            if total > MAX_BINDER_DECODED_BYTES:
                raise ValueError("BINDER_JSON_DECODED_SIZE_LIMIT_EXCEEDED")
            zf.writestr(zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0)), data)
    return buf.getvalue()


def _read_authority_pub(root: Path, rel: str) -> dict[str, str]:
    """A confined, strictly parsed ES256 public key; `normalize_authority_pub` also checks the key_id and that the point is on P-256."""
    from engine.ledger_verify import normalize_authority_pub
    doc = _strict_json(read_confined_json_bytes(root, rel, max_bytes=MAX_AUTHORITY_PUB_BYTES))
    try:
        return normalize_authority_pub(doc)
    except (TypeError, KeyError, ValueError):
        raise ValueError("AUTHORITY_PUB_INVALID") from None


def verify_binder_payload(workspace_root: Path, args: dict[str, Any]) -> dict[str, Any]:
    """Remote `verify_compliance_binder`: only the `BINDER_INPUT_SCHEMA` fields it advertises (`.json` path or `binder_json`).
    The stdio server and REST gateway call `mcp_binder_io.verify_binder_request` directly for `.zip` packs and inline keys."""
    from platforms.agent_ecosystems.mcp_binder_io import verify_binder_request
    return verify_binder_request(workspace_root, args, zip_inputs=False)


def brand_alignment_summary(repo_root: Path = INSTALL_ROOT) -> dict[str, Any]:
    """Read-only brand surface alignment; adds `repo_checkout_detected: False` outside a checkout (`mcp_binder_io.brand_alignment_report`)."""
    from platforms.agent_ecosystems.mcp_binder_io import brand_alignment_report
    return brand_alignment_report(Path(repo_root))


def readiness_summary(workspace_root: Path) -> dict[str, Any]:
    """Pure read-only inspection: never constructs the WORM ledger and never creates `.nomos42_data`.

    `authority_key_enrolled` means the key the binder verifier pins (`ENROLLED_AUTHORITY_PUB_REL`); a valid copy at
    `governance/fim_authority_pub.json` is reported separately as `authority_pub_published` and pins nothing."""
    root, docs, missing, invalid = Path(os.path.realpath(workspace_root)), dict.fromkeys(("requirements_lock", "mcp_registry")), [], []
    for key in docs:  # the two authority keys are checked by `key_ok` below
        try:
            docs[key] = _strict_json(read_confined_json_bytes(root, READINESS_FILES[key], max_bytes=MAX_BINDER_FILE_BYTES))
        except ValueError as exc:
            (missing if str(exc) == "PATH_NOT_FOUND" else invalid).append(READINESS_FILES[key])

    def key_ok(rel: str) -> bool:
        try:
            return bool(_read_authority_pub(root, rel))
        except ValueError:
            return False
    reqs = docs["requirements_lock"].get("requirements") if isinstance(docs["requirements_lock"], dict) else None
    reg = docs["mcp_registry"].get("name") if isinstance(docs["mcp_registry"], dict) else None
    count, name = len(reqs) if isinstance(reqs, list) else 0, reg if isinstance(reg, str) else ""
    return {"ok": count > 0 and bool(name), "requirements_count": count, "authority_key_enrolled": key_ok(ENROLLED_AUTHORITY_PUB_REL),
            "authority_pub_published": key_ok(READINESS_FILES["authority_pub"]), "mcp_registry_name": name,
            "missing_files": missing, "invalid_files": invalid, "conformity": CONFORMITY_NOT_CLAIMED}


OPENAI_APPS_CHALLENGE_TOKEN: str = "openai-verification-token-compliahead-2026"
STUDIO_URL: str = "http://localhost:8432/"

_STUDIO_CSS: str = ("body{background:#070708;color:#f5f5f7;font-family:Inter,-apple-system,BlinkMacSystemFont,sans-serif;padding:1.25rem;margin:0;letter-spacing:-0.011em}.card{background:#111113;border:1px solid rgba(255,255,255,0.075);border-radius:12px;padding:1rem;margin-bottom:1rem}.tag{display:inline-block;padding:.2rem .5rem;border-radius:6px;font-weight:600;font-size:.8rem;background:#1c1c21;color:#b4b4be}.lock-uri{color:#b4b4be;font-family:'JetBrains Mono',ui-monospace,monospace;text-decoration:none;margin-left:.5rem}.actions{display:flex;flex-wrap:wrap;gap:.5rem;margin-top:.75rem}.btn{background:#1c1c21;color:#f5f5f7;border:none;padding:.55rem .9rem;border-radius:8px;font-weight:600;cursor:pointer}.btn:hover{background:#26262c}.btn-primary{background:#f2f2f4;color:#09090b}#diagResult{margin-top:1rem;white-space:pre-wrap;font-family:'JetBrains Mono',ui-monospace,monospace;font-size:.8rem;color:#b4b4be}")
# Skybridge JSON-RPC 2.0 host bridge: standalone mode runs no checks and reports the exact tool to invoke.
_STUDIO_JS: str = (
    "(function(){var out=document.getElementById('diagResult'),seq=1,emb=window.parent&&window.parent!==window,allow=[window.location.origin,'https://chatgpt.com','https://chat.openai.com','https://claude.ai'],origin=window.location.origin;"
    "if(document.referrer){try{var ref=new URL(document.referrer).origin;if(allow.indexOf(ref)!==-1)origin=ref;}catch(_){}}"
    "function callTool(name){if(emb){window.parent.postMessage({jsonrpc:'2.0',id:++seq,method:'tools/call',params:{name:name,arguments:{}}},origin);out.textContent='Requested '+name+' via host bridge. Conformity: NOT CLAIMED';}"
    "else{out.textContent='This page runs no checks. Call the '+name+' tool from your MCP client for live results. Conformity: NOT CLAIMED';}}"
    "window.addEventListener('message',function(ev){if(emb&&ev.source===window.parent&&ev.origin===origin&&allow.indexOf(ev.origin)!==-1&&ev.data&&ev.data.jsonrpc==='2.0')out.textContent=JSON.stringify(ev.data,null,2);});"
    "if(emb)window.parent.postMessage({jsonrpc:'2.0',id:1,method:'ui/initialize',params:{protocolVersion:'2025-03-26',clientInfo:{name:'compliahead-studio-widget',version:'23.16.2'}}},origin);"
    "document.getElementById('chkBtn').addEventListener('click',function(){callTool('check_compliance_gaps');});"
    "document.querySelectorAll('[data-mcp-tool]').forEach(function(b){b.addEventListener('click',function(){callTool(b.getAttribute('data-mcp-tool'));});});})();")
_STYLE_HASH_B64: str = base64.b64encode(hashlib.sha256(_STUDIO_CSS.encode("utf-8")).digest()).decode("ascii")
_SCRIPT_HASH_B64: str = base64.b64encode(hashlib.sha256(_STUDIO_JS.encode("utf-8")).digest()).decode("ascii")
STUDIO_CSP: str = f"default-src 'self'; script-src 'self' 'sha256-{_SCRIPT_HASH_B64}'; style-src 'self' 'sha256-{_STYLE_HASH_B64}'; object-src 'none'; frame-ancestors 'none'"
API_CSP: str = "default-src 'none'; frame-ancestors 'none'"
_STUDIO_FRAMEWORKS: tuple[tuple[str, str], ...] = (("ISO 42001", "Statement of Applicability and AIMS controls"), ("EU AI Act", "High-risk diagnostics and prEN 18286 QMS"), ("GDPR", "Art. 17 envelope-encrypted key-shredding and Art. 30 RoPA"), ("NIST AI RMF", "GOVERN, MAP, MEASURE and MANAGE (72 subcategories)"), ("C2PA / ISCC", "Provenance tracking"))
STUDIO_HTML: str = (
    f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>CompliAhead Compliance Studio</title><style>{_STUDIO_CSS}</style></head><body>'
    '<h2>CompliAhead Studio</h2><p>AI compliance gap diagnostics</p><p class="tag">Conformity: NOT CLAIMED</p><div class="card"><h3>Frameworks the checks cover</h3><p>A capability list, not an assessment result.</p>'
    + "".join(f'<p><span class="tag">{name}</span> {text}</p>' for name, text in _STUDIO_FRAMEWORKS)
    + '<p><span class="tag">Stage-2 Local Lock</span><a class="lock-uri" href="compliahead://bootstrap">compliahead://bootstrap</a></p></div>'
    '<div class="actions"><button id="chkBtn" class="btn btn-primary">How to run gap diagnostics</button>'
    '<button type="button" class="btn" data-mcp-tool="get_readiness_summary">Readiness summary</button>'
    f'<button type="button" class="btn" data-mcp-tool="check_brand_alignment">Brand alignment</button></div><div id="diagResult"></div><script>{_STUDIO_JS}</script></body></html>')


def get_mcp_apps_tools_spec(ui_uri: str) -> list[dict[str, Any]]:
    """Build OpenAI Apps SDK & MCP 2025-03-26 tool descriptors with full safety annotations."""
    sec_read, sec_rw = [{"type": "oauth2", "scopes": ["mcp:read"]}], [{"type": "oauth2", "scopes": ["mcp:read", "mcp:write"]}]
    ro_ann = {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True}
    rw_ann, read_meta = {**ro_ann, "readOnlyHint": False}, {"securitySchemes": sec_read}
    obj = lambda props, req=(): {"type": "object", "properties": props, **({"required": list(req)} if req else {}), "additionalProperties": False}  # noqa: E731
    ui_with = lambda sec: {"openai/outputTemplate": ui_uri, "ui": {"resourceUri": ui_uri}, "securitySchemes": sec}  # noqa: E731
    s, ui_meta = {"type": "string"}, ui_with(sec_read)
    tools = [
        {"name": name, "description": desc, "annotations": ann, "_meta": meta, "inputSchema": schema}
        for name, desc, ann, meta, schema in (
            ("check_compliance_gaps", "Runs live repo recon + readiness/publish gap check across all statutory standards.", ro_ann, ui_meta, obj({"target_path": s})),
            ("run_compliance_check", "Scans code/prompt/manifest text across all 20 compliance surfaces (PolicyGate).", ro_ann, read_meta,
             obj({"content_text": s, "target_path": s, "tool_name": {"type": "string", "maxLength": 128, "description": "Optional originating tool identifier"}}, ("content_text",))),
            ("start_compliance_questionnaire", f"Returns the 6-slide CompliAhead v1.0 onboarding flow (Slide 6: completion preview + GET /api/autopilot/binder.zip) at {STUDIO_URL}, the 6-phase discovery questionnaire, and the optional Founder's beliefs modes by Jeffrey Michael Johnson.", ro_ann, ui_meta, obj({})),
            ("vet_brand_trademark_ipa", "Runs offline 21-feature IPA phonetic & homoglyph Class 9/42 pre-check on candidate app/brand names (not legal clearance).", ro_ann, read_meta, obj({"candidate_name": s}, ("candidate_name",))),
            ("verify_publish_readiness", "Evaluates 7-gate publishing readiness for a target command (git push, vercel --prod, npm publish, etc.).", ro_ann, read_meta, obj({"target_command": s})),
            ("compliahead_autopilot_binder", "Synthesizes or retrieves the live 24/7 Audit Binder (GDPR RoPA, SPDX 3.0.1 AI-SBOM, ISO 42001 SoA, EU AI Act Annex IV, NIST OSCAL) and staged auto-fixes.", rw_ann, ui_with(sec_rw),
             obj({"refresh": {"type": "boolean"}, "apply_fixes": {"type": "boolean"}})),
            ("verify_compliance_binder", "Read-only binder check: per-file SHA-256, WORM chain binding, clause section presence and pinned ES256 signature. Conformity: NOT CLAIMED.", ro_ann, read_meta, BINDER_INPUT_SCHEMA),
            ("check_brand_alignment", "Read-only check that every distribution and discovery manifest matches governance/brand_tokens.json.", ro_ann, read_meta, EMPTY_INPUT_SCHEMA),
            ("get_readiness_summary", "Read-only summary of the requirements lock, enrolled ES256 authority key and MCP registry name. Conformity: NOT CLAIMED.", ro_ann, read_meta, EMPTY_INPUT_SCHEMA),
        )
    ]
    return json.loads(json.dumps(tools))  # independent copies: no caller can mutate a shared schema, annotation or `_meta` dict


REMOTE_MCP_TOOL_NAMES: tuple[str, ...] = tuple(t["name"] for t in get_mcp_apps_tools_spec("ui://compliahead/compliance-studio"))

OPENAPI_DESCRIPTION: str = ("The /v1 operations run on the owner-started loopback REST gateway (rest_openapi_gateway.py). The remote MCP "
                            "server serves only GET /v1/openapi.json; its other /v1 paths return 404. The /v1/telegram-* Mini App "
                            "routes use CSRF and Telegram initData instead of Bearer auth and are not listed. Conformity: NOT CLAIMED.")
# Same entry as `openapi_gpt_action.yaml`: no TLS tunnel ships with the gateway, so the owner replaces this host.
OPENAPI_SERVERS: tuple[dict[str, str], ...] = ({"url": "https://compliahead.org",
                                                "description": "Placeholder for an owner-run TLS tunnel to the loopback REST gateway"},)
EXPORT_FORMATS: tuple[str, ...] = ("oscal", "spdx", "eu-annex4", "eu-art73", "gdpr-ropa", "gdpr-art33")  # engine.exporters canonical names
# Request schemas: defaults are the ones `rest_openapi_gateway.py` applies when a field is absent.
_REQUEST_SCHEMAS: dict[str, Any] = {
    "ScanRequest": {"type": "object", "required": ["content_text"], "properties": {
        "action_type": {"type": "string", "default": "REST_OPENAPI_SCAN"}, "tool_name": {"type": "string", "default": "rest_client"},
        "target_path": {"type": "string", "default": ""}, "content_text": {"type": "string"},
        "delegation_depth": {"type": "integer", "default": 0}, "metadata": {"type": "object", "additionalProperties": True}}},
    "StepUpRequest": {"type": "object", "required": ["action_summary", "diff_sha256", "semantic_target"],
                      "properties": {k: {"type": "string"} for k in ("action_summary", "diff_sha256", "semantic_target")}},
    "VerifyBinderRequest": {**BINDER_ZIP_INPUT_SCHEMA, "description": "Exactly one of binder_path, binder_json or binder_zip_b64."},
}
# (path, method, operationId, summary, bearer_required, extra response codes, request schema). Served by `rest_openapi_gateway.py`.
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
_RESPONSE_TEXT: dict[str, str] = {"200": "OK", "400": "Invalid request", "401": "Missing or invalid Bearer token", "415": "Content-Type must be application/json",
                                  "413": "Request body exceeds the size limit (4 MiB for /v1/verify-binder with a valid Bearer token, 256 KiB otherwise)"}


def build_openapi_v1_spec() -> dict[str, Any]:
    """OpenAPI 3.1 document with a `paths` object keyed by route, as `GET /v1/openapi.json` returns it (a fresh copy per call)."""
    paths: dict[str, Any] = {}
    for route, method, op_id, summary, bearer, extra, body in V1_OPERATIONS:
        op = paths.setdefault(route, {})[method] = {"operationId": op_id, "summary": summary, "security": [{"BearerAuth": []}] if bearer else [],
                                                     "responses": {c: {"description": _RESPONSE_TEXT[c]} for c in ("200", *(("401",) if bearer else ()), *extra.split())}}
        if body:  # every POST; only the step-up spool is marked consequential, as in the YAML
            op["requestBody"] = {"required": True, "content": {"application/json": {"schema": {"$ref": f"#/components/schemas/{body}"}}}}
            op["x-openai-isConsequential"] = op_id == "spoolHumanStepUpTicket"
    paths["/v1/export"]["get"]["parameters"] = [{"name": "format", "in": "query", "required": False,
                                                 "schema": {"type": "string", "enum": list(EXPORT_FORMATS), "default": "oscal"}}]
    info = {"title": "CompliAhead Local Sovereign Gateway", "version": "23.16.2", "description": OPENAPI_DESCRIPTION}
    doc = {"openapi": "3.1.0", "info": info, "servers": list(OPENAPI_SERVERS), "paths": paths,
           "components": {"securitySchemes": {"BearerAuth": {"type": "http", "scheme": "bearer"}}, "schemas": _REQUEST_SCHEMAS}}
    return json.loads(json.dumps(doc))  # no caller can mutate the shared schema constants through the result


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
    """Deterministic 64x64 shield PNG (`platforms.browser_extension.build_manifests.render_deterministic_shield_png`)."""
    from platforms.browser_extension.build_manifests import render_deterministic_shield_png
    return render_deterministic_shield_png(64)


def public_discovery_document(route: str) -> tuple[str, bytes] | None:
    """`(content_type, body)` for the unauthenticated routes `chatgpt_app_manifest.json` names, else `None`."""
    docs = {"/v1/openapi.json": lambda: ("application/json", json.dumps(build_openapi_v1_spec(), sort_keys=True).encode("utf-8")),
            "/assets/logo.png": lambda: ("image/png", logo_png_bytes()),
            "/legal/privacy": lambda: ("text/plain; charset=utf-8", PRIVACY_NOTICE_TEXT.encode("utf-8")),
            "/legal/terms": lambda: ("text/plain; charset=utf-8", TERMS_OF_SERVICE_TEXT.encode("utf-8"))}
    return docs[route]() if route in docs else None
