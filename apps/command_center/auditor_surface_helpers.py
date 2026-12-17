"""Studio auditor helpers (`apps/command_center/auditor_surface_helpers.py`), dispatched from `surface_routes.py`.

`POST /api/auditor/verify-binder` and `POST /api/auditor/verify-binder-pack` forward a validated `authority_pub`
(object or JSON text) and `expected_key_id` to `verify_binder_zip`; a malformed key or key id, or one that is not the
enrolled key when a key is enrolled (`refuse_repinning`, shared with MCP and REST), is a 400 JSON reply.
`GET /api/v1/readiness-doctor` runs the offline readiness doctor (`network_used: False`), and
`GET /api/auditor/offline-verifier.html` serves the single-file offline verifier whose CSP allows exactly its inline
style and script by SHA-256 and no network. Conformity: NOT CLAIMED."""

from __future__ import annotations

import importlib
import re
from typing import TYPE_CHECKING, Any

from apps.autopilot.binder_verifier import CONFORMITY_BANNER, verify_binder_zip

if TYPE_CHECKING:
    from apps.command_center.server import CommandCenterStudio

inferred_anger_or_yelling: bool = False

KEY_ID_RE = re.compile(r"\A[0-9a-f]{32}\Z")
AUDITOR_VERIFY_ROUTES: frozenset[str] = frozenset({"/api/auditor/verify-binder", "/api/auditor/verify-binder-pack"})
READINESS_DOCTOR_ROUTE = "/api/v1/readiness-doctor"
OFFLINE_VERIFIER_ROUTE = "/api/auditor/offline-verifier.html"
AUDITOR_GET_ROUTES: tuple[tuple[str, str], ...] = (("GET", READINESS_DOCTOR_ROUTE), ("GET", OFFLINE_VERIFIER_ROUTE))
_HTML = "text/html; charset=utf-8"


def offline_verifier_csp(hashes: dict[str, str]) -> str:
    """The HTTP CSP for the single-file verifier: the same hash-pinned style/script as its meta tag, no network, no framing."""
    return (f"default-src 'none'; script-src '{hashes['script']}'; style-src '{hashes['style']}'; img-src data:; connect-src 'none'; "
            "object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


def _refusal(studio: "CommandCenterStudio", error: str, code: int = 400) -> tuple[int, dict[str, str], bytes]:
    return studio._safe_json({"error": error, "conformity": CONFORMITY_BANNER, "conformity_claimed": False}, code)


def pinning_from_payload(payload: dict[str, Any]) -> tuple[dict[str, str] | None, str | None]:
    """`(authority_pub, expected_key_id)` validated; `ValueError` with a stable code when either is malformed or they disagree."""
    from platforms.agent_ecosystems.mcp_binder_io import parse_authority_pub
    raw_kid = payload.get("expected_key_id")
    kid = str(raw_kid).strip().lower() if isinstance(raw_kid, str) and raw_kid.strip() else None
    if raw_kid not in (None, "") and (not isinstance(raw_kid, str) or kid is None or not KEY_ID_RE.fullmatch(kid)):
        raise ValueError("EXPECTED_KEY_ID_MUST_BE_32_HEX")
    raw_pub = payload.get("authority_pub")
    pub = parse_authority_pub(raw_pub) if raw_pub not in (None, "") else None
    if pub is not None and kid is not None and pub["key_id"] != kid:
        raise ValueError("AUTHORITY_PUB_KEY_ID_MISMATCH")
    return pub, kid


def auditor_verify_post(studio: "CommandCenterStudio", route: str, payload: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
    """Both auditor verify routes. `verify-binder-pack` verifies an external pack only; the local binder is never substituted."""
    from apps.command_center import surface_routes as sr
    from apps.command_center.http_transport import AUDITOR_MAX_BODY_BYTES
    from bootstrap.cli_v1_commands import binder_verification_status, resolve_noninteractive_authority_signer
    from platforms.agent_ecosystems.mcp_binder_io import refuse_repinning
    try:
        pub, kid = pinning_from_payload(payload)
        refuse_repinning(studio.workspace_root, pub)
    except ValueError as exc:
        return _refusal(studio, str(exc))
    local = route == "/api/auditor/verify-binder" and payload.get("use_local_binder") is True
    if local:
        zip_bytes, reason = sr.build_local_auditor_pack(studio)
    else:
        zip_bytes, err = sr._decode_b64(payload.get("binder_zip_b64"), AUDITOR_MAX_BODY_BYTES)
        if zip_bytes is None:
            return _refusal(studio, err)
        reason = resolve_noninteractive_authority_signer(studio.workspace_root)[1] if route == "/api/auditor/verify-binder" else ""
    out = verify_binder_zip(zip_bytes, studio.workspace_root, expected_key_id=kid, authority_pub=pub)
    if pub is not None or kid is not None:
        out["pinned_key_source"] = "authority_pub" if pub is not None else "expected_key_id"
    if route == "/api/auditor/verify-binder":
        return studio._safe_json(sr._annotate_verdict(out, reason))
    return studio._safe_json({**out, "verification_status": binder_verification_status(out)})


def readiness_doctor_report(studio: "CommandCenterStudio") -> tuple[int, dict[str, Any]]:
    """Offline only: `online` is never passed, so no tier opens a socket. Exit 2 (structural failure) is still a 200 report."""
    try:
        mod = importlib.import_module("scripts.category_b_readiness_doctor")
    except ImportError as exc:  # an install without `scripts/` cannot run the doctor
        return 503, {"ok": False, "error": f"READINESS_DOCTOR_UNAVAILABLE:{type(exc).__name__}", "network_used": False, "conformity": "NOT CLAIMED"}
    code, report = mod.run_readiness_doctor(studio.workspace_root, online=False)
    return 200, {**report, "exit_code": code}  # `network_used` and `conformity` are the doctor's own values, not overwritten here


def offline_verifier_page(studio: "CommandCenterStudio") -> tuple[int, dict[str, str], bytes]:
    from bootstrap.cli_v1_commands import CliRefusal, build_single_file_auditor_html
    try:
        html, hashes = build_single_file_auditor_html()
    except (CliRefusal, OSError) as exc:
        return _refusal(studio, f"OFFLINE_VERIFIER_UNAVAILABLE:{exc or type(exc).__name__}", 500)
    hdrs = {**studio._security_headers(), "Content-Security-Policy": offline_verifier_csp(hashes), "Content-Type": _HTML,
            "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"}
    return 200, hdrs, html.encode("utf-8")


def auditor_get(studio: "CommandCenterStudio", route: str) -> tuple[int, dict[str, str], bytes] | None:
    if route == READINESS_DOCTOR_ROUTE:
        code, body = readiness_doctor_report(studio)
        return studio._safe_json(body, code)
    if route == OFFLINE_VERIFIER_ROUTE:
        return offline_verifier_page(studio)
    return None


__all__ = [
    "AUDITOR_GET_ROUTES", "AUDITOR_VERIFY_ROUTES", "OFFLINE_VERIFIER_ROUTE", "READINESS_DOCTOR_ROUTE", "auditor_get", "auditor_verify_post",
    "offline_verifier_csp", "offline_verifier_page", "pinning_from_payload", "readiness_doctor_report",
]
