#!/usr/bin/env python3
"""
CompliAhead Hardened Multi-Modal Local/QR Verification Portal Server (`apps/verification/portal_server.py`).
Exposes:
- `GET /pwa/index.html`, `/pwa/pwa.css`, `/pwa/pwa.js`, `/pwa/manifest.webmanifest`, `/pwa/sw.js`
- `GET /api/challenge` (mints WebAuthn + Screen-Chroma + Gesture/Lip-Sync challenge + QR SVG + CSRF token)
- `POST /api/enroll-guardian`, `/api/verify-quorum`, `/api/companion-receipt` (via `portal_verify_routes.py`)
- `POST /api/wallet-pass` (mints 3-Mode Apple `.pkpass` / Local HTML5 / Google Pass Save-Link); the `.pkpass` is CMS-signed
  when `COMPLIAHEAD_PKPASS_CERT_PEM` + `COMPLIAHEAD_PKPASS_KEY_PEM` (optional `COMPLIAHEAD_APPLE_WWDR_PEM`, `COMPLIAHEAD_APPLE_TEAM_ID`) are set
Hardened with a CSP allowing no inline script or style, thread-safe challenge locks, DNS-rebinding & CSRF guards.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import HTTPServer
from pathlib import Path
from typing import Any

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from apps.verification.biometric_quorum_engine import generate_multimodal_challenge  # noqa: E402
from apps.verification.loopback_http_guard import LoopbackHttpSecurityGuard  # noqa: E402
from apps.verification.portal_handoff_routes import HandoffState, dispatch_handoff_get  # noqa: E402
from apps.verification.portal_http_transport import (  # noqa: E402
    CSP_HEADER,
    MAX_BODY_BYTES,
    build_portal_http_server,
    serve_portal_until_interrupted,
)
from apps.verification.portal_verify_routes import dispatch_portal_verify_post  # noqa: E402
from apps.verification.qr_and_wallet_pass import (  # noqa: E402
    generate_compliance_wallet_pass,
    render_qr_svg,
)
from apps.verification.webauthn_crypto import GuardianKeyStore  # noqa: E402
from bootstrap.brand_loader import load_brand_tokens, resolve_workspace_data_dir  # noqa: E402
from bootstrap.questionnaire_wizard import COMPLIANCE_TIERS  # noqa: E402
from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors  # noqa: E402
from engine.integrity_ledger import PersistentWormLedgerFIM, derive_fim_hmac_key  # noqa: E402

inferred_anger_or_yelling: bool = False

CHALLENGE_TTL_SECONDS = 300.0
MAX_ACTIVE_CHALLENGES = 500
PASS_COMPLIANCE_TIERS = frozenset(str(t.get("value", "")) for t in COMPLIANCE_TIERS) - {""}
ALLOWED_HOST_PREFIXES = ("127.0.0.1", "localhost", "[::1]")
PWA_STATIC_ROUTES: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app": ("index.html", "text/html; charset=utf-8"),
    "/pwa": ("index.html", "text/html; charset=utf-8"),
    "/pwa/index.html": ("index.html", "text/html; charset=utf-8"),
    "/pwa/pwa.css": ("pwa.css", "text/css; charset=utf-8"),
    "/pwa/pwa.js": ("pwa.js", "application/javascript; charset=utf-8"),
    "/pwa/cameraless.js": ("cameraless.js", "application/javascript; charset=utf-8"),
    "/pwa/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json"),
    "/pwa/sw.js": ("sw.js", "application/javascript; charset=utf-8"),
}


class MultiModalVerificationPortal:
    """Socketless-testable request dispatcher & HTTP server state for multi-modal human verification."""

    def __init__(
        self,
        workspace_root: str | Path,
        rp_id: str = "localhost",
        origin: str = "http://localhost:8421",
        default_ticket_id: str = "",
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        cleaned_rp = str(rp_id or "localhost").strip().lower()
        self.rp_id = "localhost" if cleaned_rp in ("", "127.0.0.1", "::1", "[::1]", "0.0.0.0") else cleaned_rp
        self.origin = origin
        self.default_ticket_id = str(default_ticket_id or "").strip()[:64]
        self.pwa_dir = Path(__file__).resolve().parent / "mobile_pwa"
        self.brand_tokens = load_brand_tokens(self.workspace_root)
        self.brand_title = str(self.brand_tokens.get("store_title", "CompliAhead Verification Portal"))
        data_dir = resolve_workspace_data_dir(self.workspace_root, prefer_legacy_if_present=True)
        anchors_dir = data_dir / "anchors"
        verify_no_symlink_ancestors(anchors_dir, boundary=self.workspace_root)
        data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        anchors_dir.mkdir(exist_ok=True, mode=0o700)
        self.guardian_store = GuardianKeyStore(anchors_dir / "enrolled_guardians.json")
        self.csrf_token = secrets.token_urlsafe(24)
        self._challenges_lock = threading.RLock()
        self.active_challenges: dict[str, dict[str, Any]] = {}
        self.handoff = HandoffState()

    def _data_dir(self) -> Path:
        resolved = resolve_workspace_data_dir(self.workspace_root, prefer_legacy_if_present=True)
        return resolved if resolved.is_dir() else (self.workspace_root / ".nomos42_data")

    def _anchor_files(self) -> tuple[Path, Path]:
        """The ledger always seals `.nomos42_data`; a workspace brand token can point `_data_dir()` elsewhere, so it comes second."""
        return self.workspace_root / ".nomos42_data" / "anchors" / "fim_anchor.json", self._data_dir() / "anchors" / "fim_anchor.json"

    def _pin_guardians_beside_ledger(self) -> None:
        """Approving a ticket creates the ledger dir, which every later start resolves; keys must be pinned there."""
        anchors_dir = self._data_dir() / "anchors"
        target = (anchors_dir / "enrolled_guardians.json").resolve()
        with self._challenges_lock:
            if self.guardian_store.store_path != target:
                verify_no_symlink_ancestors(anchors_dir, boundary=self.workspace_root)
                anchors_dir.mkdir(exist_ok=True, mode=0o700)
                self.guardian_store = GuardianKeyStore(target)

    def _validate_headers(self, method: str, path: str, headers: dict[str, str], body_bytes: bytes) -> tuple[int, str]:
        norm = {str(k).lower(): str(v) for k, v in headers.items()}
        csrf_hdr = "x-compliahead-csrf" if "x-compliahead-csrf" in norm else "x-nomos-csrf"
        verdict = LoopbackHttpSecurityGuard.validate_request(
            method=method,
            headers=headers,
            body_bytes=body_bytes,
            path=path,
            max_body_bytes=MAX_BODY_BYTES,
            expected_csrf_token=self.csrf_token,
            csrf_header_name=csrf_hdr,
        )
        return verdict.status_code, verdict.message

    def dispatch_request(
        self,
        method: str,
        raw_path: str,
        headers: dict[str, str] | None = None,
        body_bytes: bytes = b"",
    ) -> tuple[int, dict[str, str], bytes]:
        hdrs = headers or {"Host": "127.0.0.1:8421"}
        parsed = urllib.parse.urlsplit(raw_path)
        route, qs, verb = parsed.path, urllib.parse.parse_qs(parsed.query), method.upper()
        status_chk, msg_chk = self._validate_headers(method, route, hdrs, body_bytes)
        resp_headers = LoopbackHttpSecurityGuard.security_headers(CSP_HEADER)
        if status_chk != 200:
            err = json.dumps({"error": msg_chk}).encode("utf-8")
            return status_chk, {**resp_headers, "Content-Type": "application/json"}, err

        if verb == "GET" and route in PWA_STATIC_ROUTES:
            fname, ctype = PWA_STATIC_ROUTES[route]
            return 200, {**resp_headers, "Content-Type": ctype}, (self.pwa_dir / fname).read_bytes()

        if verb == "GET":
            handoff_resp = dispatch_handoff_get(self, route, qs, resp_headers)
            if handoff_resp is not None:
                return handoff_resp

        if verb == "GET" and route == "/api/challenge":
            sem_target = str((qs.get("semantic_target") or ["PUBLISH_RELEASE"])[0])[:64]
            ticket_id = str((qs.get("ticket_id") or [self.default_ticket_id])[0])[:64]
            ch = generate_multimodal_challenge(semantic_target=sem_target, ticket_id=ticket_id)
            now_mono = time.monotonic()
            ch["issued_monotonic"] = now_mono
            # W3-GAP-01: a challenge minted after the first WORM seal must carry a server-pinned digest into the ceremony.
            ch["sealed_at_mint"] = any(os.path.lexists(p) for p in self._anchor_files())
            with self._challenges_lock:
                expired = [
                    k
                    for k, v in self.active_challenges.items()
                    if now_mono - float(v.get("issued_monotonic", 0.0)) > CHALLENGE_TTL_SECONDS
                ]
                for cid in expired:
                    self.active_challenges.pop(cid, None)
                while len(self.active_challenges) >= MAX_ACTIVE_CHALLENGES:
                    self.active_challenges.pop(next(iter(self.active_challenges)), None)
                self.active_challenges[ch["challenge_b64url"]] = ch

            pair_url = f"{self.origin}/pwa/index.html?challenge_id={ch['challenge_b64url']}"
            out = {
                "challenge": ch,
                "csrf_token": self.csrf_token,
                "pairing_url": pair_url,
                "pairing_qr_svg": render_qr_svg(pair_url),
                "brand_title": self.brand_title,
            }
            return 200, {**resp_headers, "Content-Type": "application/json"}, json.dumps(out).encode("utf-8")

        if verb == "POST":
            try:
                payload = json.loads(body_bytes.decode("utf-8") or "{}")
            except (UnicodeDecodeError, ValueError):
                return 400, {**resp_headers, "Content-Type": "application/json"}, b'{"error":"INVALID_JSON"}'
            if not isinstance(payload, dict):
                return 400, {**resp_headers, "Content-Type": "application/json"}, b'{"error":"JSON_OBJECT_REQUIRED"}'

            verify_resp = dispatch_portal_verify_post(
                self, route, hdrs, payload, resp_headers, CHALLENGE_TTL_SECONDS, ledger_cls=PersistentWormLedgerFIM
            )
            if verify_resp is not None:
                return verify_resp

            if route == "/api/wallet-pass":
                default_name = str(self.brand_tokens.get("display_name", "CompliAhead Project"))
                data_dir = self._data_dir()
                anchor_file = next((p for p in self._anchor_files() if p.is_file() and not p.is_symlink()), None)
                ext_key = os.environ.get("NOMOS42_KEY_FILE", "").strip()
                key_file = Path(ext_key).expanduser() if ext_key else (data_dir / "anchors" / "fim_session.key")
                real_merkle = "0" * 64
                if anchor_file is not None:
                    try:
                        real_merkle = str(json.loads(anchor_file.read_text(encoding="utf-8")).get("merkle_root") or ("0" * 64))
                    except (OSError, ValueError):
                        pass
                jwt_key: bytes | None = None
                if key_file.is_file() and not key_file.is_symlink():
                    raw_k = key_file.read_bytes()
                    if len(raw_k) == 64:
                        jwt_key = derive_fim_hmac_key(raw_k[:32], raw_k[32:])
                sa_key = os.environ.get("COMPLIAHEAD_GOOGLE_WALLET_SA_KEY_PEM", "").strip()
                pk_env = {n: os.environ.get(f"COMPLIAHEAD_{n}", "").strip() for n in ("PKPASS_CERT_PEM", "PKPASS_KEY_PEM", "APPLE_WWDR_PEM")}
                pk_path = {n: (Path(v).expanduser() if v else None) for n, v in pk_env.items()}
                json_hdrs = {**resp_headers, "Content-Type": "application/json"}
                tier = str(payload.get("compliance_tier", "enterprise"))
                if tier not in PASS_COMPLIANCE_TIERS:  # pass content is the catalog tier and the sealed WORM root, never caller text
                    return 400, json_hdrs, b'{"error":"PKPASS_COMPLIANCE_TIER_INVALID"}'
                if (any(pk_path.values()) or sa_key) and real_merkle == "0" * 64:
                    return 409, json_hdrs, b'{"error":"PKPASS_WORM_ANCHOR_REQUIRED"}'
                try:  # a configured signer (cert, key, WWDR) that is incomplete, missing or symlinked answers 503, never an unsigned pass
                    if any(pk_path.values()) and not all(p is not None and p.is_file() and not p.is_symlink() for p in pk_path.values()):
                        raise PermissionError("PKPASS_SIGNER_MISCONFIGURED")
                    pass_bundle = generate_compliance_wallet_pass(
                        project_name=str(payload.get("project_name", default_name))[:64],
                        compliance_tier=tier,
                        merkle_root=real_merkle[:64],
                        verify_url=f"{self.origin}/pwa/index.html",
                        jwt_hmac_secret=jwt_key,
                        google_service_account_key_pem=Path(sa_key) if sa_key else None,
                        google_service_account_email=os.environ.get("COMPLIAHEAD_GOOGLE_WALLET_SA_EMAIL", "").strip(),
                        signer_cert_pem=pk_path["PKPASS_CERT_PEM"],
                        signer_key_pem=pk_path["PKPASS_KEY_PEM"],
                        wwdr_cert_pem=pk_path["APPLE_WWDR_PEM"],
                        strict_apple_identity=True,
                    )  # `COMPLIAHEAD_APPLE_TEAM_ID` is read by the bundle builder, so its source is reported as ENV
                except (RuntimeError, OSError, ValueError, subprocess.SubprocessError):  # env-configured signer unusable
                    return 503, json_hdrs, b'{"error":"PKPASS_SIGNING_UNAVAILABLE"}'
                pkpass_bytes = pass_bundle["apple_pkpass_bytes"]
                self.handoff.store_pass(pass_bundle["serial_number"], pkpass_bytes)
                resp_obj = {
                    "serial_number": pass_bundle["serial_number"],
                    "pkpass_size_bytes": len(pkpass_bytes),
                    "pkpass_sha256": hashlib.sha256(pkpass_bytes).hexdigest(),
                    "pkpass_download_url": f"/api/wallet-pass.pkpass?serial={urllib.parse.quote(pass_bundle['serial_number'], safe='')}",
                    "apple_pkpass_pkcs7_signed": pass_bundle["apple_pkpass_pkcs7_signed"],
                    "apple_team_identifier_source": pass_bundle["apple_team_identifier_source"],
                    "local_html5_flip_pass": pass_bundle["local_html5_flip_pass"],
                    "google_pass_save_url": pass_bundle["google_pass_save_url"],
                    "google_pass_status": pass_bundle["google_pass_status"],
                }
                return 200, json_hdrs, json.dumps(resp_obj).encode("utf-8")

        return 404, {**resp_headers, "Content-Type": "application/json"}, b'{"error":"NOT_FOUND"}'


def create_portal_http_server(
    port: int = 8421,
    workspace_root: str | Path = ".",
    bind_and_activate: bool = True,
    ticket_id: str = "",
) -> tuple[HTTPServer, MultiModalVerificationPortal]:
    """Create loopback `127.0.0.1` Threaded HTTPServer bound to `MultiModalVerificationPortal`."""
    portal = MultiModalVerificationPortal(
        workspace_root=workspace_root,
        rp_id="localhost",
        origin=f"http://localhost:{port}",
        default_ticket_id=ticket_id,
    )
    return build_portal_http_server(portal, port, bind_and_activate=bind_and_activate), portal


def cli_launch_multimodal_portal(port: int = 8421, workspace_root: str | Path = ".", ticket_id: str = "") -> int:
    """CLI entrypoint for `./compliahead verify-human --port 8421 [--ticket-id <id>]`."""
    os.umask(0o077)
    srv, _ = create_portal_http_server(port=port, workspace_root=workspace_root, bind_and_activate=True, ticket_id=ticket_id)
    return serve_portal_until_interrupted(srv, port, ticket_id)
