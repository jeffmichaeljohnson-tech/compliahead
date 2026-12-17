"""
CompliAhead ISO/IEC 18004 Scannable QR Encoder & 3-Mode Apple/Google Pass Generator
(`apps/verification/qr_and_wallet_pass.py` — `F56`).

Implements:
1. Re-exports ISO 18004 QR Code Matrix & SVG Renderer from `apps.verification.qr_iso18004`.
2. 3-Mode Compliance Attestation Pass Generator:
   - Mode 1: Apple PassKit `.pkpass` ZIP with valid PNG icons, SHA-1 `manifest.json`, and a detached
     PKCS#7/CMS DER `signature` via `openssl cms -sign -md sha256` (`smime` only when `cms` is unavailable);
     `teamIdentifier` from the caller, `COMPLIAHEAD_APPLE_TEAM_ID`, or the signer certificate's `OU=` Team ID (a
     caller/env value must match that `OU=`), and `passTypeIdentifier` from the certificate's `UID=` when signing.
   - Mode 2: Zero-Account Offline HTML5 Flip-Card Pass with zero inline style attributes and embedded QR SVG.
   - Mode 3: Google Pass Save-Link (`https://pay.google.com/gp/v/save/<jwt>`), RS256-signed when a service account
     key is configured; otherwise an HS256 preview that `google_pass_status` reports as not accepted by Google.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import io
import json
import os
import re
import secrets
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
import zlib
from pathlib import Path
from typing import Any

from apps.verification.webauthn_crypto import PINNED_OPENSSL, resolve_openssl_binary
from apps.verification.qr_iso18004 import (
    QR_VERSION_TABLE,
    encode_iso18004_qr_matrix,
    render_qr_svg,
    rs_encode_codewords,
)
from bootstrap.brand_loader import load_brand_tokens
from engine import clean_subproc_env

inferred_anger_or_yelling: bool = False
GOOGLE_PASS_RS256_SIGNED = "RS256_SIGNED"
GOOGLE_PASS_UNSIGNED_PREVIEW = "UNSIGNED_PREVIEW_HS256_NOT_ACCEPTED_BY_GOOGLE"
PKPASS_ASSET_SIZES: dict[str, tuple[int, int]] = {
    "icon.png": (29, 29), "icon@2x.png": (58, 58), "icon@3x.png": (87, 87), "logo.png": (160, 50), "logo@2x.png": (320, 100),
}
_TEAM_ID_RE = re.compile(r"[A-Z0-9]{10}")
_PASS_TYPE_RE = re.compile(r"pass(?:\.[A-Za-z0-9-]+)+")
_PASS_CSS = (
    ".wallet-pass-body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;"
    "background:#0f172a;color:#f8fafc;font-family:system-ui,sans-serif}"
    ".wallet-pass-card{max-width:28rem;padding:1.5rem;border:1px solid #34d399;border-radius:1rem;background:#1e293b}"
    ".card-title{margin:0 0 .75rem;font-size:1.25rem}"
    ".qr-stage-box{margin-top:1rem;padding:.75rem;background:#fff;border-radius:.5rem}"
    ".qr-stage-box svg{display:block;width:100%;height:auto}"
)


def _make_minimal_png(width: int = 29, height: int = 29, rgb: tuple[int, int, int] = (16, 185, 129)) -> bytes:
    """Synthesize a valid RFC 2083 PNG binary image using pure stdlib `struct` + `zlib`."""
    raw_rows = b"".join(b"\x00" + bytes(rgb) * width for _ in range(height))

    def _chunk(tag: bytes, body: bytes) -> bytes:
        crc = zlib.crc32(tag + body) & 0xFFFFFFFF
        return struct.pack(">I", len(body)) + tag + body + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(raw_rows, 9)) + _chunk(b"IEND", b"")


def _signing_failed(proc: subprocess.CompletedProcess[bytes], what: str = "CMS .pkpass") -> RuntimeError:
    # Report the return code only: OpenSSL 3+ stderr names the key and certificate paths it could not read.
    return RuntimeError(f"OpenSSL {what} signing failed: rc={proc.returncode}")


def _openssl_env(tmp_dir: Path) -> dict[str, str]:
    extra = {"SYSTEMROOT": os.environ.get("SYSTEMROOT", "")} if sys.platform == "win32" else None
    return clean_subproc_env(tmp_dir, extra)


def _sign_pkpass_manifest_openssl(
    manifest_bytes: bytes,
    signer_cert_pem: Path,
    signer_key_pem: Path,
    wwdr_cert_pem: Path | None = None,
) -> bytes:
    """Detached DER CMS signature over `manifest.json` (`cms -sign -md sha256`; `smime -sign` only if `cms` is absent).
    A configured WWDR intermediate that is missing or a symlink is refused: a pass without it fails on device."""
    if signer_cert_pem.is_symlink() or signer_key_pem.is_symlink():
        raise PermissionError("Refusing symlinked PKCS#7 signer certificate or key")
    if wwdr_cert_pem is not None and (wwdr_cert_pem.is_symlink() or not wwdr_cert_pem.is_file()):
        raise PermissionError("PKPASS_WWDR_CERT_UNUSABLE")
    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        man_p, sig_p = tdir / "manifest.json", tdir / "signature"
        man_p.write_bytes(manifest_bytes)
        common = ["-binary", "-outform", "DER", "-signer", str(signer_cert_pem), "-inkey", str(signer_key_pem), "-in", str(man_p), "-out", str(sig_p)]
        common += ["-certfile", str(wwdr_cert_pem)] if wwdr_cert_pem is not None else []
        env, openssl = _openssl_env(tdir), resolve_openssl_binary()
        proc = subprocess.run([openssl, "cms", "-sign", "-md", "sha256", *common], env=env, capture_output=True, timeout=10, check=False)
        if proc.returncode != 0:
            probe = subprocess.run([openssl, "cms", "-help"], env=env, capture_output=True, timeout=10, check=False)
            if b"-sign" in probe.stdout + probe.stderr:
                raise _signing_failed(proc)
            proc = subprocess.run([openssl, "smime", "-sign", *common], env=env, capture_output=True, timeout=10, check=False)
            if proc.returncode != 0:
                raise _signing_failed(proc)
        return sig_p.read_bytes()


def _cert_subject_value(cert_pem_path: Path, attribute: str, pattern: re.Pattern[str]) -> str:
    """The one distinct `attribute` value of the certificate subject matching `pattern`, else "".

    `RFC2253,sep_multiline` prints one RDN per indented line with commas inside values escaped, so a value such as
    `O=Example\\, OU=ZZZZZ99999` cannot pose as a second `OU`."""
    with tempfile.TemporaryDirectory() as tmp:
        proc = subprocess.run(
            [resolve_openssl_binary(), "x509", "-noout", "-subject", "-nameopt", "RFC2253,sep_multiline", "-in", str(cert_pem_path)],
            env=_openssl_env(Path(tmp)), capture_output=True, text=True, timeout=10, check=False,
        )
    rdns = [ava for line in proc.stdout.splitlines() if line.startswith("    ") for ava in line.strip().split(" + ")] if proc.returncode == 0 else []
    found = {val for key, _, val in (ava.partition("=") for ava in rdns) if key == attribute and pattern.fullmatch(val)}
    return found.pop() if len(found) == 1 else ""


def build_signed_pkpass_bundle(
    pass_json_obj: dict[str, Any],
    serial_prefix: str,
    signer_cert_pem: Path | None = None,
    signer_key_pem: Path | None = None,
    wwdr_cert_pem: Path | None = None,
    team_identifier: str = "",
    *,
    strict_apple_identity: bool = False,
) -> tuple[bytes, bool, str, str]:
    """Return `(pkpass_zip, cms_signed, team_identifier, team_source)`; SHA-1 `manifest.json` lists every asset (PassKit spec).

    When signing, the Pass Type ID certificate's `OU=` Team ID must equal a caller/env Team ID (Apple refuses a pass
    whose `teamIdentifier` differs from its signer), and its `UID=` becomes `passTypeIdentifier`. With
    `strict_apple_identity` (the portal), signing also needs a real Team ID, a certificate `UID=` and the WWDR intermediate."""
    signing = bool(signer_cert_pem and signer_key_pem and signer_cert_pem.is_file() and signer_key_pem.is_file())
    cert_team = _cert_subject_value(signer_cert_pem, "OU", _TEAM_ID_RE) if signing and signer_cert_pem else ""
    cert_pass_type = _cert_subject_value(signer_cert_pem, "UID", _PASS_TYPE_RE) if signing and signer_cert_pem else ""
    team, source = team_identifier.strip(), "CALLER"
    if not team:
        team, source = os.environ.get("COMPLIAHEAD_APPLE_TEAM_ID", "").strip(), "ENV"
    if team and not _TEAM_ID_RE.fullmatch(team):
        raise ValueError(f"PKPASS_TEAM_IDENTIFIER_INVALID:{source}")
    if team and cert_team and team != cert_team:
        raise ValueError(f"PKPASS_TEAM_IDENTIFIER_CERT_MISMATCH:{source}")
    if not team:
        team, source = cert_team, "CERT_OU"
    if not team:  # synthetic: Apple `passd` refuses it, and `apple_team_identifier_source` says so
        team, source = f"{serial_prefix[:7]}SOV", "SYNTHETIC"
    if signing and strict_apple_identity and (source == "SYNTHETIC" or not cert_pass_type or wwdr_cert_pem is None):
        raise ValueError("PKPASS_APPLE_IDENTITY_INCOMPLETE")  # a pass Apple Wallet would refuse is not signed at all
    pass_obj = {**pass_json_obj, "teamIdentifier": team, **({"passTypeIdentifier": cert_pass_type} if cert_pass_type else {})}
    pass_bytes = json.dumps(pass_obj, indent=2, sort_keys=True).encode("utf-8")
    files_for_zip: dict[str, bytes] = {"pass.json": pass_bytes, **{name: _make_minimal_png(w, h) for name, (w, h) in PKPASS_ASSET_SIZES.items()}}
    manifest_obj = {name: hashlib.sha1(content).hexdigest() for name, content in sorted(files_for_zip.items())}  # noqa: S324
    manifest_bytes = json.dumps(manifest_obj, indent=2, sort_keys=True).encode("utf-8")
    files_for_zip["manifest.json"] = manifest_bytes
    if signing and signer_cert_pem and signer_key_pem:
        files_for_zip["signature"] = _sign_pkpass_manifest_openssl(manifest_bytes, signer_cert_pem, signer_key_pem, wwdr_cert_pem)
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname, fbytes in files_for_zip.items():
            zf.writestr(fname, fbytes)
    return zip_buf.getvalue(), signing, team, source


def _sign_rs256_openssl(message: bytes, service_account_key_pem: Path) -> bytes:
    if service_account_key_pem.is_symlink() or not service_account_key_pem.is_file():
        raise PermissionError("Refusing missing or symlinked Google Wallet service account key")
    with tempfile.TemporaryDirectory() as tmp:  # a private TMPDIR: the no-argument env creates `.nomos42_data/tmp` in the repo
        proc = subprocess.run(
            [resolve_openssl_binary(), "dgst", "-sha256", "-sign", str(service_account_key_pem)],
            input=message, env=_openssl_env(Path(tmp)), capture_output=True, timeout=5, check=False,
        )
    if proc.returncode != 0 or not proc.stdout:
        raise _signing_failed(proc, "RS256")
    return proc.stdout


def generate_compliance_wallet_pass(
    project_name: str,
    compliance_tier: str,
    merkle_root: str,
    verify_url: str,
    signer_cert_pem: Path | None = None,
    signer_key_pem: Path | None = None,
    wwdr_cert_pem: Path | None = None,
    jwt_hmac_secret: bytes | None = None,
    google_service_account_key_pem: Path | None = None,
    google_service_account_email: str = "",
    team_identifier: str = "",
    *,
    strict_apple_identity: bool = False,
) -> dict[str, Any]:
    """Generate all 3 Compliance Pass formats (Apple .pkpass, Local HTML5, Google Wallet Save-Link)."""
    tokens = load_brand_tokens()
    display = str(tokens.get("display_name", "CompliAhead"))
    slug = str(tokens.get("slug", "compliahead"))
    effective_secret = secrets.token_bytes(32) if jwt_hmac_secret is None else bytes(jwt_hmac_secret)
    if len(effective_secret) < 16:
        raise ValueError("jwt_hmac_secret must be at least 16 bytes")

    serial_prefix = slug.upper()[:10]
    serial = f"{serial_prefix}-{hashlib.sha256(f'{project_name}|{merkle_root}'.encode('utf-8')).hexdigest()[:12].upper()}"
    pass_json_obj = {
        "formatVersion": 1,
        "passTypeIdentifier": f"pass.org.{slug}.compliance",
        "serialNumber": serial,
        "organizationName": f"{display} Sovereign AI Governance",
        "description": f"{display} {compliance_tier.upper()} Compliance Attestation",
        "backgroundColor": "rgb(15, 23, 42)",
        "foregroundColor": "rgb(248, 250, 252)",
        "labelColor": "rgb(52, 211, 153)",
        "barcode": {
            "format": "PKBarcodeFormatQR",
            "message": verify_url,
            "messageEncoding": "iso-8859-1",
        },
        "generic": {
            "primaryFields": [{"key": "project", "label": "GOVERNED PROJECT", "value": project_name}],
            "secondaryFields": [
                {"key": "tier", "label": "COMPLIANCE TIER", "value": compliance_tier.upper()},
                {"key": "merkle", "label": "WORM MERKLE ROOT", "value": merkle_root[:16]},
            ],
        },
    }
    pkpass_bytes, signed_pkcs7, team, team_source = build_signed_pkpass_bundle(
        pass_json_obj, serial_prefix, signer_cert_pem, signer_key_pem, wwdr_cert_pem, team_identifier, strict_apple_identity=strict_apple_identity
    )

    qr_svg = render_qr_svg(verify_url)
    esc_display = html.escape(display)
    esc_proj = html.escape(project_name)
    esc_tier = html.escape(compliance_tier.upper())
    esc_root = html.escape(merkle_root[:24])
    html5_pass = (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>{esc_display} Pass — {esc_proj}</title>"
        f"<link rel='stylesheet' href='data:text/css;base64,{base64.b64encode(_PASS_CSS.encode('utf-8')).decode('ascii')}'></head>"
        "<body class='wallet-pass-body'>"
        "<article class='card wallet-pass-card'>"
        f"<h1 class='card-title'>{esc_proj}</h1>"
        f"<p>Tier: <strong>{esc_tier}</strong> | Serial: <code>{serial}</code></p>"
        f"<p>WORM Root: <code>{esc_root}...</code></p>"
        f"<div class='qr-stage-box'>{qr_svg}</div>"
        "</article></body></html>"
    )

    google_signed = google_service_account_key_pem is not None and bool(google_service_account_email)
    jwt_alg = "RS256" if google_signed else "HS256"
    jwt_hdr = base64.urlsafe_b64encode(json.dumps({"alg": jwt_alg, "typ": "JWT"}).encode("utf-8")).rstrip(b"=").decode("ascii")
    jwt_claims = {
        "iss": google_service_account_email if google_signed else f"{slug}-sovereign-issuer@{slug}.local",
        "aud": "google",
        "typ": "savetowallet",
        "iat": int(time.time()),
        "payload": {
            "genericObjects": [
                {
                    "id": f"{slug}.{serial.lower()}",
                    "classId": f"{slug}.compliance_attestation_v23",
                    "cardTitle": {"defaultValue": {"language": "en-US", "value": project_name}},
                    "header": {"defaultValue": {"language": "en-US", "value": f"Tier: {compliance_tier.upper()}"}},
                    "barcode": {"type": "QR_CODE", "value": verify_url},
                }
            ]
        },
    }
    jwt_body = base64.urlsafe_b64encode(json.dumps(jwt_claims, separators=(",", ":")).encode("utf-8")).rstrip(b"=").decode("ascii")
    signing_input = f"{jwt_hdr}.{jwt_body}".encode("ascii")
    raw_jwt_sig = (
        _sign_rs256_openssl(signing_input, google_service_account_key_pem)
        if google_signed and google_service_account_key_pem is not None
        else hmac.new(effective_secret, signing_input, hashlib.sha256).digest()
    )
    jwt_sig = base64.urlsafe_b64encode(raw_jwt_sig).rstrip(b"=").decode("ascii")
    google_save_url = f"https://pay.google.com/gp/v/save/{jwt_hdr}.{jwt_body}.{jwt_sig}"

    return {
        "serial_number": serial,
        "apple_pkpass_bytes": pkpass_bytes,
        "apple_pkpass_pkcs7_signed": signed_pkcs7,
        "apple_team_identifier": team,
        "apple_team_identifier_source": team_source,
        "local_html5_flip_pass": html5_pass,
        "google_pass_save_url": google_save_url,
        "google_pass_status": GOOGLE_PASS_RS256_SIGNED if google_signed else GOOGLE_PASS_UNSIGNED_PREVIEW,
        "qr_svg": qr_svg,
    }


__all__ = [
    "GOOGLE_PASS_RS256_SIGNED",
    "GOOGLE_PASS_UNSIGNED_PREVIEW",
    "PINNED_OPENSSL",
    "PKPASS_ASSET_SIZES",
    "QR_VERSION_TABLE",
    "encode_iso18004_qr_matrix",
    "build_signed_pkpass_bundle",
    "generate_compliance_wallet_pass",
    "render_qr_svg",
    "rs_encode_codewords",
]
