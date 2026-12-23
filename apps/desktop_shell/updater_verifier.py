"""
ES256-Signed Update Manifest Builder & Fail-Closed Verifier (`apps/desktop_shell/updater_verifier.py`).

Builds a deterministic manifest shaped like Tauri v2 `latest.json` and verifies it in two stages.
`verify_update_manifest` runs BEFORE any download: public `https://` URL on port 443 (no loopback, private,
link-local, CGNAT, reserved or IPv4-mapped literal, no `localhost` / `.local` / `.localhost` / `.internal` name),
strict semver anti-downgrade, duplicate-key rejection, optional signed `expires_at`, and an ES256 (P-256/SHA-256)
signature over a domain-separated message checked with `engine.p256_verify.verify_p256_sha256`. `verify_update`
then checks the downloaded bytes against the signed digest. Every failure raises `UpdaterVerificationError`.

Limits: the `signature` field is ES256 `r:s` hex, not minisign, so `tauri-plugin-updater` cannot consume this file;
no install path calls `verify_update` yet. A release signed without `expires_at` can still be replayed while it is
newer than the installed version (freeze attack); `expires_at` is appended to the signed message when present.
Hostnames are checked as text: DNS that resolves a public name to a private address is not detected here.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
from datetime import datetime, timezone
import unicodedata
from typing import Any, Callable
from urllib.parse import urlsplit

from engine.p256_verify import verify_p256_sha256

inferred_anger_or_yelling: bool = False

UPDATER_DOMAIN = "COMPLIAHEAD-UPDATER-V1"
_SEMVER_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?$"
)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SIG_RE = re.compile(r"^[0-9a-f]{1,64}:[0-9a-f]{1,64}$")
SUPPORTED_PLATFORMS = ("darwin-aarch64", "darwin-x86_64", "windows-x86_64", "linux-x86_64")
_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")
_ISO_UTC_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa", ".corp", ".intranet", ".private")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
MAX_MANIFEST_BYTES = 65_536


class UpdaterVerificationError(ValueError):
    """Raised for any manifest or artifact that fails verification."""


def parse_semver(version: object) -> tuple[int, int, int, tuple[Any, ...] | None]:
    if not isinstance(version, str) or not _SEMVER_RE.fullmatch(version):
        raise UpdaterVerificationError(f"UPDATER_INVALID_SEMVER:{version!r}")
    major, minor, patch, pre = _SEMVER_RE.fullmatch(version).groups()  # type: ignore[union-attr]
    pre_ids = None if pre is None else tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return int(major), int(minor), int(patch), pre_ids


def semver_is_newer(candidate: str, current: str) -> bool:
    """True only when `candidate` > `current` under SemVer 2.0.0 precedence (a release outranks its prereleases)."""
    c, k = parse_semver(candidate), parse_semver(current)
    if c[:3] != k[:3]:
        return c[:3] > k[:3]
    if c[3] is None or k[3] is None:
        return c[3] is None and k[3] is not None
    return c[3] > k[3]


def require_https_url(url: object) -> str:
    if not isinstance(url, str) or any(unicodedata.category(ch) in {"Cc", "Cf", "Zs", "Zl", "Zp"} for ch in url):
        raise UpdaterVerificationError("UPDATER_URL_INVALID")
    try:
        parts = urlsplit(url)
    except ValueError as exc:  # e.g. NFKC-normalised netloc characters
        raise UpdaterVerificationError("UPDATER_URL_INVALID") from exc
    if parts.scheme != "https" or not parts.hostname or "@" in parts.netloc or "\\" in url or parts.fragment:
        raise UpdaterVerificationError("UPDATER_URL_NOT_HTTPS")
    try:
        port = parts.port
    except ValueError as exc:
        raise UpdaterVerificationError("UPDATER_URL_PORT_INVALID") from exc
    host = parts.hostname.lower()
    host = host[:-1] if host.endswith(".") else host  # one root dot; `ex.com..` stays malformed
    bracket_not_ip = "[" in parts.netloc and not _is_ip_literal(host)  # IPvFuture `[v1.x]` and similar
    blocked_name = host == "localhost" or host.endswith(_BLOCKED_SUFFIXES) or "%" in host or bracket_not_ip
    if port not in (None, 443) or blocked_name or _is_internal_ip_host(host):
        raise UpdaterVerificationError("UPDATER_URL_SSRF_BLOCKED")
    return url


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _is_internal_ip_host(host: str) -> bool:
    """True for a non-public IP literal, a non-canonical numeric host (`127.1`, `0x7f.1`), a single-label name, or non-ASCII."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        last = host.rsplit(".", 1)[-1]
        return not _HOST_RE.fullmatch(host) or "." not in host or last.isdigit() or last.startswith("0x")
    embedded = [ip.ipv4_mapped, ip.sixtofour, *(ip.teredo or ()), ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF) if ip in _NAT64 else None] if ip.version == 6 else []
    return any(not a.is_global or a.is_multicast or a.is_reserved for a in (ip, *(e for e in embedded if e is not None)))


def _parse_iso_utc(value: object, code: str) -> datetime:
    if not isinstance(value, str) or not _ISO_UTC_RE.fullmatch(value):
        raise UpdaterVerificationError(code)
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise UpdaterVerificationError(code) from exc


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise UpdaterVerificationError(f"UPDATER_MANIFEST_DUPLICATE_KEY:{key!r}")
        out[key] = value
    return out


def signing_message(platform: str, version: str, url: str, sha256_hex: str) -> bytes:
    return "|".join([UPDATER_DOMAIN, platform, version, url, sha256_hex]).encode("utf-8")


def _signed_message(platform: str, version: str, url: str, sha256_hex: str, expires_at: str | None) -> bytes:
    """`signing_message`, plus `|<expires_at>` when the manifest carries one, so stripping the expiry breaks the signature."""
    base = signing_message(platform, version, url, sha256_hex)
    return base + b"|" + expires_at.encode("ascii") if expires_at is not None else base


signed_message = _signed_message  # the exact transcript `verify_update_manifest` checks; shared with updater_manifest_builder


def _require_platform(platform: object) -> str:
    if not isinstance(platform, str) or platform not in SUPPORTED_PLATFORMS:
        raise UpdaterVerificationError(f"UPDATER_PLATFORM_INVALID:{platform!r}")
    return platform


def build_latest_json(
    version: str,
    pub_date: str,
    notes: str,
    artifacts: dict[str, tuple[str, bytes]],
    signer: Callable[[bytes], str],
    *,
    expires_at: str | None = None,
) -> str:
    """Render a deterministic `latest.json`; `artifacts` maps platform -> (https URL, artifact bytes)."""
    parse_semver(version)
    if expires_at is not None:
        _parse_iso_utc(expires_at, "UPDATER_MANIFEST_EXPIRY_INVALID")
    if not artifacts:
        raise UpdaterVerificationError("UPDATER_NO_ARTIFACTS")
    platforms: dict[str, dict[str, str]] = {}
    for target in artifacts:
        _require_platform(target)
    for platform in sorted(artifacts):
        url, blob = artifacts[platform]
        require_https_url(url)
        digest = hashlib.sha256(blob).hexdigest()
        sig = signer(_signed_message(platform, version, url, digest, expires_at))
        if not isinstance(sig, str) or not _SIG_RE.fullmatch(sig):
            raise UpdaterVerificationError("UPDATER_SIGNER_OUTPUT_INVALID")
        platforms[platform] = {"sha256": digest, "signature": sig, "url": url}
    doc: dict[str, Any] = {"notes": str(notes), "platforms": platforms, "pub_date": str(pub_date), "version": version}
    if expires_at is not None:
        doc["expires_at"] = expires_at
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def verify_update_manifest(
    manifest_text: str | bytes,
    platform: str,
    current_version: str,
    authority_pub: dict[str, str],
    *,
    now_iso: str | None = None,
) -> dict[str, Any]:
    """Fail-closed pre-download check of one platform entry: shape, anti-downgrade, expiry, URL, digest field, ES256."""
    raw = manifest_text.encode("utf-8") if isinstance(manifest_text, str) else bytes(manifest_text)
    if len(raw) > MAX_MANIFEST_BYTES:
        raise UpdaterVerificationError("UPDATER_MANIFEST_TOO_LARGE")
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    except UpdaterVerificationError:
        raise
    except (UnicodeDecodeError, ValueError) as exc:
        raise UpdaterVerificationError("UPDATER_MANIFEST_NOT_JSON") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("platforms"), dict):
        raise UpdaterVerificationError("UPDATER_MANIFEST_SHAPE_INVALID")
    version = doc.get("version")
    if not semver_is_newer(str(version) if isinstance(version, str) else "", current_version):
        raise UpdaterVerificationError(f"UPDATER_DOWNGRADE_OR_REPLAY_REJECTED:{version!r}<={current_version!r}")
    expires_at = doc.get("expires_at")
    if expires_at is not None:
        expiry = _parse_iso_utc(expires_at, "UPDATER_MANIFEST_EXPIRY_INVALID")
        # `now_iso` pins the clock for tests; production callers omit it and the current UTC time applies.
        now = _parse_iso_utc(now_iso, "UPDATER_NOW_INVALID") if now_iso is not None else datetime.now(timezone.utc)
        if now >= expiry:
            raise UpdaterVerificationError(f"UPDATER_MANIFEST_EXPIRED:{expires_at}")
    for target in doc["platforms"]:
        _require_platform(target)
    entry = doc["platforms"].get(_require_platform(platform))
    if not isinstance(entry, dict):
        raise UpdaterVerificationError(f"UPDATER_PLATFORM_MISSING:{platform}")
    url = require_https_url(entry.get("url"))
    recorded = entry.get("sha256")
    if not isinstance(recorded, str) or not _HEX64_RE.fullmatch(recorded):
        raise UpdaterVerificationError("UPDATER_DIGEST_FIELD_INVALID")
    sig = entry.get("signature")
    if not isinstance(sig, str) or not _SIG_RE.fullmatch(sig):
        raise UpdaterVerificationError("UPDATER_SIGNATURE_FIELD_INVALID")
    if not isinstance(authority_pub, dict) or authority_pub.get("alg") != "ES256":
        raise UpdaterVerificationError("UPDATER_AUTHORITY_PUB_INVALID")
    r_hex, s_hex = sig.split(":")
    message = _signed_message(platform, str(version), url, recorded, expires_at)
    if not verify_p256_sha256(authority_pub.get("qx"), authority_pub.get("qy"), message, r_hex, s_hex):
        raise UpdaterVerificationError("UPDATER_SIGNATURE_INVALID")
    return {"status": "MANIFEST_VERIFIED", "platform": platform, "to_version": version, "url": url, "expected_sha256": recorded}


def verify_update(
    manifest_text: str | bytes,
    platform: str,
    artifact: bytes,
    current_version: str,
    authority_pub: dict[str, str],
    *,
    now_iso: str | None = None,
) -> dict[str, Any]:
    """`verify_update_manifest`, then the downloaded bytes against the signed digest. Returns a summary or raises."""
    checked = verify_update_manifest(manifest_text, platform, current_version, authority_pub, now_iso=now_iso)
    if not isinstance(artifact, (bytes, bytearray)):
        raise UpdaterVerificationError("UPDATER_ARTIFACT_NOT_BYTES")
    actual = hashlib.sha256(bytes(artifact)).hexdigest()
    if not hmac.compare_digest(actual, checked["expected_sha256"]):
        raise UpdaterVerificationError("UPDATER_ARTIFACT_DIGEST_MISMATCH")
    return {
        "status": "UPDATE_VERIFIED",
        "platform": platform,
        "from_version": current_version,
        "to_version": checked["to_version"],
        "url": checked["url"],
        "sha256": actual,
    }


__all__ = [
    "SUPPORTED_PLATFORMS",
    "UPDATER_DOMAIN",
    "UpdaterVerificationError",
    "build_latest_json",
    "parse_semver",
    "require_https_url",
    "semver_is_newer",
    "signed_message",
    "signing_message",
    "verify_update",
    "verify_update_manifest",
]
