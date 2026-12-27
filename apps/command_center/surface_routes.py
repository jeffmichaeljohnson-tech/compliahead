"""
Auditor, Surfaces, C2PA Sandbox and MCP Bridge Routes (`apps/command_center/surface_routes.py`).

`GET /auditor` + `POST /api/auditor/verify-binder`, `GET /surfaces` + `GET /api/surfaces`,
`GET /sandbox/c2pa-media` + `POST /api/sandbox/c2pa-media`, the Shield Lab API, and the
`POST /api/mcp-jsonrpc` bridge, and the OS Layer live ceremony routes (`ceremony_state.py`).
The bridge grants no MCP write scope.

v1: `GET /api/autopilot/binder.zip` (served here, ahead of `onboarding_routes`) and the local-binder verify path sign
the manifest with a non-interactive external authority key when one matches the pinned `fim_authority_pub.json`
(never the Keychain, never `/dev/tty`); `GET /api/v1/capabilities`, `GET /api/statutory-delta/status`,
`POST /api/auditor/verify-binder-pack` and `POST /api/trademark-docket/screen-offline` are offline and read-only.
W6: both verify routes forward a validated `authority_pub` / `expected_key_id`; `GET /api/v1/readiness-doctor` and
`GET /api/auditor/offline-verifier.html` are served by `auditor_surface_helpers.py`.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import importlib.util
import json
import os
import stat
import time
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

from apps.autopilot.binder_inspection import studio_binder
from apps.autopilot.binder_templates import package_auditor_zip
from apps.autopilot.workspace_scope import ScanUnavailable
from apps.autopilot.binder_verifier import CONFORMITY_BANNER
from apps.command_center.auditor_surface_helpers import AUDITOR_GET_ROUTES, AUDITOR_VERIFY_ROUTES, auditor_get, auditor_verify_post
from apps.command_center.ceremony_state import dispatch_ceremony_get, dispatch_ceremony_post
from apps.command_center.shield_lab import list_shields, run_shield
from apps.verification.c2pa_pki_verifier import MAX_PEM_BYTES, verify_c2pa_certificate_chain
from apps.verification.portal_server import CHALLENGE_TTL_SECONDS
from apps.verification.webauthn_crypto import verify_webauthn_es256_assertion_typed
from bootstrap.cli_v1_commands import PIN_REL, V1_SUBCOMMANDS, CliRefusal, binder_verification_status, resolve_noninteractive_authority_signer, statutory_delta_status

if TYPE_CHECKING:
    from apps.command_center.server import CommandCenterStudio

inferred_anger_or_yelling: bool = False

MAX_MEDIA_BYTES = 4 * 1024 * 1024
C2PA_MARKERS: tuple[tuple[str, bytes], ...] = (("JUMBF_BOX", b"jumb"), ("C2PA_LABEL", b"c2pa"), ("C2PA_MANIFEST_BOX", b"caBX"))
_REPO_ROOT = Path(__file__).resolve().parents[2]  # checkout fallback; packaged files resolve per top-level package
SIG_ABSENT = "SIGNATURE_REQUIRED_BY_PINNED_KEY_BUT_ABSENT"
V1_ROUTES: tuple[tuple[str, str], ...] = (
    ("GET", "/api/v1/capabilities"),
    ("GET", "/api/statutory-delta/status"),
    ("GET", "/api/autopilot/binder.zip"),
    ("POST", "/api/auditor/verify-binder"),
    ("POST", "/api/auditor/verify-binder-pack"),
    ("POST", "/api/trademark-docket/screen-offline"),
    *AUDITOR_GET_ROUTES,
)

HTTP_SURFACES: tuple[tuple[str, str, str], ...] = (
    ("Adaptive OS-Layer Root (/)", "GET", "/"),
    ("OS Layer V5 (Menu-Bar Guardian)", "GET", "/os-layer"),
    ("Classic Studio (/studio)", "GET", "/studio"),
    ("Onboarding Slides 1-6 (/onboarding)", "GET", "/onboarding"),
    ("24/7 Organizer (View 2)", "GET", "/?view=organizer"),
    ("Advanced Studio (View 3)", "GET", "/?view=advanced"),
    ("Autopilot status", "GET", "/api/autopilot/status"),
    ("Shield Lab registry", "GET", "/api/shield-lab"),
    ("Auditor verification", "GET", "/auditor"),
    ("C2PA media sandbox", "GET", "/sandbox/c2pa-media"),
    ("MCP widget", "GET", "/widget/mcp-app"),
    ("Verification PWA", "GET", "/pwa/index.html"),
)
FILE_SURFACES: tuple[tuple[str, str, str], ...] = (
    ("VS Code extension", "platforms/vscode_extension/extension.js", "Needs a VS Code host; not run here."),
    ("Browser extension", "platforms/browser_extension/manifest.chrome.json", "Needs a browser host; not run here."),
    ("Desktop shell", "apps/desktop_shell/src-tauri/src/main.rs", "Needs a Tauri build."),
    ("iOS companion", "apps/verification/ios_companion/NomosMobileApp.swift", "Needs a device with Secure Enclave."),
    ("watchOS companion", "apps/verification/watchos/NomosWatchApp.swift", "Needs a device with Secure Enclave."),
    ("macOS companion", "apps/verification/macos_desktop/NomosVerifierApp.swift", "Needs a device with Secure Enclave."),
    ("Wear OS companion", "apps/verification/wearos/NomosWatchApprovalActivity.kt", "Needs an Android build and device."),
)


def packaged_file(rel: str) -> Path | None:
    """Locate `rel` under its top-level package's import location(s), then the checkout root; regular non-symlink only.

    A wheel or split install can place `platforms` and `apps` under different `sys.path` entries, so a path computed
    from this module's own location is not evidence about the other package."""
    top, _, rest = rel.partition("/")
    try:
        spec = importlib.util.find_spec(top)
    except (ImportError, ValueError):
        spec = None
    bases = [Path(b) for b in (spec.submodule_search_locations or [])] if spec is not None and spec.submodule_search_locations else []
    for base in (*bases, _REPO_ROOT / top):
        cand = base / rest
        if os.path.lexists(cand) and stat.S_ISREG(os.lstat(cand).st_mode):
            return cand
    return None


def build_surfaces_report(studio: "CommandCenterStudio", headers: dict[str, str]) -> dict[str, Any]:
    """Dispatch every listed loopback route in-process and report the observed status code."""
    http_rows = []
    for label, method, path in HTTP_SURFACES:
        code, _, _ = studio.dispatch_request(method, path, headers)
        http_rows.append({"label": label, "method": method, "path": path, "status_code": code, "live": code == 200})
    file_rows = [
        {"label": label, "path": path, "file_present": packaged_file(path) is not None, "execution_status": "NOT_EXECUTED_BY_THIS_SERVER", "note": note}
        for label, path, note in FILE_SURFACES
    ]
    return {"http_surfaces": http_rows, "file_surfaces": file_rows, "conformity": CONFORMITY_BANNER}


def _c2pa_trust_anchors() -> tuple[bytes, str]:
    """`COMPLIAHEAD_C2PA_TRUST_ANCHORS_PEM`: a regular file <= 64 KiB, opened without following a symlink or blocking on a FIFO."""
    env = os.environ.get("COMPLIAHEAD_C2PA_TRUST_ANCHORS_PEM", "").strip()
    if not env:
        return b"", "PKI_TRUST_ANCHORS_NOT_CONFIGURED"
    try:
        with os.fdopen(os.open(Path(env).expanduser(), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)), "rb") as fh:
            data = fh.read(MAX_PEM_BYTES + 1) if stat.S_ISREG(os.fstat(fh.fileno()).st_mode) else b""
    except OSError:
        data = b""
    return (data, "") if 0 < len(data) <= MAX_PEM_BYTES else (b"", "PKI_TRUST_ANCHORS_UNREADABLE")


def inspect_media_bytes(raw: bytes, filename: str, sidecar: Any = None) -> dict[str, Any]:
    """Hash media, verify C2PA 2.1 JUMBF/COSE_Sign1/data hashes when present, and optionally check sidecar X.509 chain."""
    from apps.verification.c2pa_jumbf_parser import verify_c2pa_media
    anchors, reason = _c2pa_trust_anchors()
    c2pa = verify_c2pa_media(raw, trust_anchors_pem=anchors, trust_anchors_reason=reason)
    scope = "C2PA 2.1 JUMBF, COSE_Sign1, data hash, and claim assertion hash verification performed." if c2pa["jumbf_present"] else "Byte-marker detection and optional signer X.509 chain check only. No COSE claim signature validation is performed."
    out: dict[str, Any] = {**c2pa, "filename": filename[:128], "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "markers_found": [n for n, m in C2PA_MARKERS if m in raw], "scope": scope}
    if not c2pa["jumbf_present"]:
        out.pop("pki_chain_verified", None); out.pop("pki_reason", None)
        try: side = json.loads(sidecar) if isinstance(sidecar, str) and len(sidecar) <= 4 * MAX_PEM_BYTES else sidecar
        except ValueError: side = None
        if isinstance(side, dict) and isinstance(side.get("signer_cert_pem"), str):
            pki = verify_c2pa_certificate_chain(side["signer_cert_pem"], str(side.get("chain_cert_pem") or ""), anchors) if anchors else {"pki_chain_verified": False, "pki_reason": reason}
            out.update({"pki_chain_verified": pki["pki_chain_verified"] is True, "pki_reason": str(pki["pki_reason"])})
    return out


def _decode_b64(raw: Any, limit: int) -> tuple[bytes | None, str]:
    if not isinstance(raw, str) or not raw:
        return None, "BASE64_FIELD_REQUIRED"
    if len(raw) > (limit * 4 // 3) + 8:
        return None, "PAYLOAD_TOO_LARGE"
    try:
        return base64.b64decode(raw, validate=True), ""
    except (binascii.Error, ValueError):
        return None, "INVALID_BASE64"


def build_local_auditor_pack(studio: "CommandCenterStudio") -> tuple[bytes, str]:
    """The workspace pack, signed when a non-interactive authority key matches the pin; returns `(zip, signer_reason)`."""
    with studio_binder(studio.workspace_root) as (organizer, summary):
        signer, reason = resolve_noninteractive_authority_signer(studio.workspace_root)
        args = (organizer.binder_dir, organizer.fixes_dir, summary)
        if signer is not None:
            try:
                return package_auditor_zip(*args, authority_signer=signer), reason
            except ScanUnavailable:
                raise
            except (OSError, ValueError) as exc:
                reason = f"SIGNING_FAILED:{type(exc).__name__}"
        return package_auditor_zip(*args), reason


def _annotate_verdict(out: dict[str, Any], signer_reason: str) -> dict[str, Any]:
    """Diagnostics only: `integrity_ok` is never raised here. A pinned key with no usable signer is a local preview."""
    out["verification_status"] = binder_verification_status(out)
    out["authority_signer"] = signer_reason
    if signer_reason not in ("OK", "NO_PINNED_AUTHORITY") and (out.get("manifest_signature") or {}).get("reason") == SIG_ABSENT:
        out.update({"unsigned_local_preview": True, "unsigned_local_preview_reason": signer_reason})
    return out


def build_capabilities(studio: "CommandCenterStudio") -> dict[str, Any]:
    """What this install offers; reads only file and environment presence, never a key."""
    return {
        "api_version": "v1",
        "cli_subcommands": list(V1_SUBCOMMANDS),
        "routes": [{"method": m, "path": r} for m, r in V1_ROUTES],
        "network": {"default": "OFF", "cli_opt_in_flag": "--enable-network", "studio_routes_use_network": False,
                    "policy": "https only, port 443, every DNS answer public unicast, vetted address dialled, no redirects, no proxy"},
        "authority_signer": {"pinned_authority_present": os.path.lexists(Path(studio.workspace_root) / PIN_REL),
                             "noninteractive_key_configured": bool(os.environ.get("NOMOS42_AUTHORITY_PRIVKEY_PATH", "").strip()), "keychain_read": False},
        "offline_auditor_html": {"cli": "export-auditor-html --output <path>", "connect_src": "none", "sibling_assets_required": False},
        "conformity": CONFORMITY_BANNER,
        "conformity_claimed": False,
        "legal_conclusion": False,
    }


def screen_docket_offline(payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Screen a pasted registry reply; nothing is fetched, and `source_url` is the caller's citation (https only)."""
    from cloud.https_transport_guard import HttpsTransportSecurityError, validate_public_https_url
    from cloud.trademark_docket_oracles import DocketOracleError, normalize_docket, parse_docket_payload

    base = {"legal_conclusion": False, "network_used": False}
    registry, candidate, text = str(payload.get("registry", "")).upper(), str(payload.get("candidate", "")).strip(), payload.get("docket_payload")
    if registry not in ("USPTO", "EUIPO") or not 0 < len(candidate) <= 128 or not isinstance(text, str) or not text:
        return 400, {**base, "error": "SCREEN_OFFLINE_FIELDS_INVALID: registry USPTO|EUIPO, candidate, docket_payload required"}
    try:
        source_url = validate_public_https_url(str(payload.get("source_url", "")), allow_query=True)
        fields = parse_docket_payload(text.encode("utf-8"), str(payload.get("content_type", ""))[:96])
    except (HttpsTransportSecurityError, DocketOracleError) as exc:
        return 400, {**base, "error": f"SCREEN_OFFLINE_REFUSED:{exc}"}
    res = normalize_docket(registry, fields, candidate, source_url)
    if not res["docket"]["application_number"]:  # an unrecognised payload must not read as "screened, 0 conflicts"
        return 400, {**base, "error": "SCREEN_OFFLINE_REFUSED:DOCKET_APPLICATION_NUMBER_MISSING"}
    return 200, {**base, **res, "mode": "OFFLINE_PASTED_PAYLOAD", "source_url_asserted_by_caller": True, "epistemic_tier": "BOUNDED_INFERENCE",
                 "candidate_conflict_count": len(res["candidate_conflicts"])}


def _mcp_gateway(studio: "CommandCenterStudio") -> SimpleNamespace:
    from bootstrap.brand_loader import load_brand_tokens
    from engine.integrity_ledger import PersistentWormLedgerFIM
    from engine.policy_gate import PolicyGate

    ledger = PersistentWormLedgerFIM(studio.workspace_root)
    return SimpleNamespace(workspace_root=studio.workspace_root, tokens=load_brand_tokens(studio.workspace_root), ledger=ledger, gate=PolicyGate(studio.workspace_root, ledger))


def dispatch_surface_get(
    studio: "CommandCenterStudio", route: str, headers: dict[str, str]
) -> tuple[int, dict[str, str], bytes] | None:
    if route == "/api/shield-lab":
        return studio._safe_json(list_shields())
    if route == "/api/surfaces":
        return studio._safe_json(build_surfaces_report(studio, headers))
    if route == "/api/autopilot/binder.zip":
        try:
            zip_bytes, reason = build_local_auditor_pack(studio)
        except ScanUnavailable as error:
            return studio._safe_json({"error": str(error)}, 409)
        hdrs = {**studio._security_headers(), "Content-Type": "application/zip", "Content-Disposition": 'attachment; filename="compliahead_24x7_auditor_pack.zip"',
                "X-CompliAhead-Manifest-Signed": "1" if reason == "OK" else "0"}
        if reason not in ("OK", "NO_PINNED_AUTHORITY"):
            hdrs["X-CompliAhead-Unsigned-Local-Preview"] = reason
        return 200, hdrs, zip_bytes
    if route == "/api/v1/capabilities":
        return studio._safe_json(build_capabilities(studio))
    if (auditor := auditor_get(studio, route)) is not None:
        return auditor
    if route == "/api/statutory-delta/status":
        try:
            return studio._safe_json(statutory_delta_status(studio.workspace_root))
        except (CliRefusal, ValueError, OSError) as exc:
            return studio._safe_json({"error": str(exc) or type(exc).__name__, "network_used": False}, 409)
    return dispatch_ceremony_get(studio, route)


def verify_hardware_passkey_post(
    studio: "CommandCenterStudio", payload: dict[str, Any]
) -> tuple[int, dict[str, str], bytes]:
    """Cryptographically verify a WebAuthn ES256 hardware assertion against an active single-use challenge."""
    ch_id = str(payload.get("challenge_b64url", "")).strip()
    if not ch_id:
        return studio._safe_json({"verified": False, "reason": "CHALLENGE_REQUIRED"}, 400)
    with studio.portal._challenges_lock:
        challenge = studio.portal.active_challenges.get(ch_id)
        if challenge is None or challenge.get("passkey_consumed") or challenge.get("passkey_verified"):
            return studio._safe_json({"verified": False, "reason": "UNKNOWN_OR_REPLAYED_CHALLENGE"}, 400)
        elapsed_s = time.monotonic() - float(challenge.get("issued_monotonic", 0.0))
        if elapsed_s > CHALLENGE_TTL_SECONDS:
            studio.portal.active_challenges.pop(ch_id, None)
            return studio._safe_json({"verified": False, "reason": "CHALLENGE_EXPIRED"}, 403)
        ticket_id = str(challenge.get("ticket_id", "")).strip()
        min_dwell = float(challenge.get("min_dwell_ms", 1500.0))
        if ticket_id and (elapsed_s * 1000.0) < min_dwell:
            return studio._safe_json({"verified": False, "reason": "SERVER_MONOTONIC_DWELL_BELOW_MINIMUM"}, 403)
        challenge["passkey_consumed"] = True

    studio.portal._pin_guardians_beside_ledger()
    assertion_obj = payload.get("webauthn_assertion")
    telem = payload.get("client_telemetry") if isinstance(payload.get("client_telemetry"), dict) else None
    contract = verify_webauthn_es256_assertion_typed(
        assertion=assertion_obj if isinstance(assertion_obj, dict) else {},
        expected_challenge_b64url=ch_id,
        expected_rp_id=studio.rp_id,
        expected_origin=studio.origin,
        guardian_store=studio.portal.guardian_store,
        client_telemetry=telem,
    )
    if not contract.verified:
        return studio._safe_json({"verified": False, "reason": contract.reason}, 403)
    with studio.portal._challenges_lock:
        active_ch = studio.portal.active_challenges.get(ch_id)
        if active_ch is None:
            return studio._safe_json({"verified": False, "reason": "UNKNOWN_OR_REPLAYED_CHALLENGE"}, 400)
        active_ch["passkey_verified"] = True
        active_ch["verified_credential_id"] = contract.credential_id
    return studio._safe_json(
        {
            "verified": True,
            "reason": contract.reason,
            "credential_id": contract.credential_id,
            "guardian_label": contract.guardian_label,
            "sign_count": contract.sign_count,
            "user_verified": True,
        }
    )


def dispatch_surface_post(
    studio: "CommandCenterStudio", route: str, payload: dict[str, Any]
) -> tuple[int, dict[str, str], bytes] | None:
    if route == "/api/verify-passkey":
        return verify_hardware_passkey_post(studio, payload)
    if route == "/api/shield-lab/run":
        code, body = run_shield(str(payload.get("shield", ""))[:96], payload.get("args"))
        return studio._safe_json(body, code)
    if route == "/api/auditor/export-full-pack":
        from apps.command_center.auditor_surface_helpers import export_full_pack_post
        return export_full_pack_post(studio, payload)
    if route in AUDITOR_VERIFY_ROUTES:  # `authority_pub` / `expected_key_id` forwarded; malformed -> 400
        try:
            return auditor_verify_post(studio, route, payload)
        except ScanUnavailable as error:
            return studio._safe_json({"error": str(error)}, 409)
    if route == "/api/trademark-docket/screen-offline":
        code, body = screen_docket_offline(payload)
        return studio._safe_json(body, code)
    if route == "/api/sandbox/c2pa-media":
        raw, err = _decode_b64(payload.get("media_b64"), MAX_MEDIA_BYTES)
        if raw is None:
            return studio._safe_json({"error": err}, 400)
        if len(raw) > MAX_MEDIA_BYTES:
            return studio._safe_json({"error": "PAYLOAD_TOO_LARGE"}, 400)
        return studio._safe_json(inspect_media_bytes(raw, str(payload.get("filename", "upload")), payload.get("sidecar") or payload.get("manifest_json")))
    if route == "/api/mcp-jsonrpc":
        from platforms.agent_ecosystems.mcp_jsonrpc_router import dispatch_mcp_jsonrpc

        reply = dispatch_mcp_jsonrpc(_mcp_gateway(studio), payload, granted_scopes=frozenset())
        if reply is None:
            return 204, studio._security_headers(), b""
        return studio._safe_json(json.loads(json.dumps(reply, default=str)))
    return dispatch_ceremony_post(studio, route, payload)


__all__ = [
    "V1_ROUTES", "build_capabilities", "build_local_auditor_pack", "build_surfaces_report", "packaged_file", "screen_docket_offline",
    "dispatch_surface_get", "dispatch_surface_post", "inspect_media_bytes", "verify_hardware_passkey_post",
]
