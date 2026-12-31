"""Binder input resolution shared by the stdio MCP server, the REST gateway and the Studio auditor routes.

`verify_binder_request` accepts exactly one binder source: a confined `.zip` auditor pack or `.json` binder document
(`binder_path`), bounded base64 ZIP bytes (`binder_zip_b64`), or a binder document object / JSON text (`binder_json`).
An optional ES256 key arrives inline (`authority_pub`, object or JSON text) or as a confined `.json` (`authority_pub_path`).
All `.zip` verification is delegated to `apps.autopilot.binder_verifier.verify_binder_zip`. Conformity: NOT CLAIMED.

`normalize_assessment_metadata` rewrites stale exporter metadata on the MCP and REST export paths (the exporter in the
protected `engine/` is not edited), and `brand_alignment_report` reports `repo_checkout_detected: False` for an
unpacked wheel or an unbootstrapped project. None of these functions writes to disk."""

from __future__ import annotations

import base64, binascii, copy, os  # noqa: E401
from pathlib import Path
from typing import Any

from platforms.agent_ecosystems.mcp_studio_assets import (
    BINDER_INPUT_SCHEMA, BINDER_ZIP_INPUT_SCHEMA, CONFORMITY_NOT_CLAIMED, KEY_ID_RE, MAX_AUTHORITY_PUB_BYTES, MAX_BINDER_FILE_BYTES, MAX_BINDER_ZIP_B64_CHARS,
    _read_authority_pub, _strict_json, _utf8_ok, pack_binder_entries, read_confined_json_bytes,
)

inferred_anger_or_yelling: bool = False

BINDER_PATH_SUFFIXES: tuple[str, ...] = (".json", ".zip")
BINDER_REQUEST_FIELDS: frozenset[str] = frozenset(BINDER_ZIP_INPUT_SCHEMA["properties"])
LEGACY_BINDER_FIELDS: frozenset[str] = frozenset(BINDER_INPUT_SCHEMA["properties"])
OSCAL_METADATA_VERSION: str = "23.16.2"
OSCAL_METADATA_TITLE: str = "CompliAhead OSCAL v1.1.2 Assessment Results"
STALE_METADATA_VERSIONS: frozenset[str] = frozenset({"22.0.0"})
# Root manifests present only in a source checkout; a wheel ships the Python packages without them.
REPO_CHECKOUT_MARKERS: tuple[str, ...] = ("manifest.json", "gemini-extension.json", "governance/brand_tokens.json")
CHARTER_REL: str = "governance/AIMS_AND_GDPR_CHARTER.json"


def parse_authority_pub(value: Any) -> dict[str, str]:
    """An inline ES256 key (object or JSON text), strictly parsed; `normalize_authority_pub` checks the point and `key_id`."""
    from engine.ledger_verify import normalize_authority_pub
    if isinstance(value, str):
        if len(value) > MAX_AUTHORITY_PUB_BYTES or not _utf8_ok(value):
            raise ValueError("AUTHORITY_PUB_INVALID")
        try:
            value = _strict_json(value.encode("utf-8"))
        except ValueError:
            raise ValueError("AUTHORITY_PUB_INVALID") from None
    if not isinstance(value, dict):
        raise ValueError("AUTHORITY_PUB_INVALID")
    try:
        return normalize_authority_pub(value)
    except (TypeError, KeyError, ValueError):
        raise ValueError("AUTHORITY_PUB_INVALID") from None


def decode_binder_zip_b64(value: Any, max_chars: int = MAX_BINDER_ZIP_B64_CHARS) -> bytes:
    """Strict base64 (no whitespace, no URL alphabet), length-checked before decoding."""
    if not isinstance(value, str) or not value:
        raise ValueError("BINDER_ZIP_B64_MUST_BE_NON_EMPTY_STRING")
    if len(value) > max_chars:
        raise ValueError("BINDER_ZIP_B64_SIZE_LIMIT_EXCEEDED")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("BINDER_ZIP_B64_INVALID") from None


def _binder_json_doc(value: Any) -> Any:
    if isinstance(value, str):
        if len(value) > MAX_BINDER_FILE_BYTES or not _utf8_ok(value):
            raise ValueError("JSON_UNPARSEABLE")
        return _strict_json(value.encode("utf-8"))
    return value


def resolve_binder_zip(root: Path, args: dict[str, Any]) -> bytes:
    """ZIP bytes for exactly one binder source; every refusal is a `ValueError` with a stable code."""
    has_path, has_zip = (args.get(k) not in (None, "") for k in ("binder_path", "binder_zip_b64"))
    has_json = args.get("binder_json") is not None
    if has_path + has_zip + has_json != 1:
        raise ValueError("EXACTLY_ONE_OF_BINDER_PATH_OR_BINDER_JSON_REQUIRED")  # code kept stable; binder_zip_b64 is the third source
    if has_zip:
        return decode_binder_zip_b64(args["binder_zip_b64"])
    if has_json:
        return pack_binder_entries(_binder_json_doc(args["binder_json"]))
    raw = read_confined_json_bytes(root, args["binder_path"], max_bytes=MAX_BINDER_FILE_BYTES, suffixes=BINDER_PATH_SUFFIXES)
    is_zip = Path(args["binder_path"].strip()).suffix.lower() == ".zip"  # the suffix the reader checked (`x.zip/` included)
    return raw if is_zip else pack_binder_entries(_strict_json(raw))


def resolve_authority_pub(root: Path, args: dict[str, Any]) -> tuple[dict[str, str] | None, str | None]:
    """`(key, source)` from `authority_pub` or `authority_pub_path` (at most one), else `(None, None)`."""
    inline, rel = args.get("authority_pub"), args.get("authority_pub_path")
    has_inline, has_path = inline not in (None, ""), rel not in (None, "")
    if has_inline and has_path:
        raise ValueError("AT_MOST_ONE_OF_AUTHORITY_PUB_OR_AUTHORITY_PUB_PATH")
    if has_inline:
        return parse_authority_pub(inline), "authority_pub"
    return (_read_authority_pub(root, rel), "authority_pub_path") if has_path else (None, None)


def refuse_repinning(root: Path, pub: dict[str, Any] | None, kid: str | None = None) -> None:
    """When a `fim_authority_pub.json` key is enrolled, a request `authority_pub` / `authority_pub_path` must be that key
    (MCP, REST and Studio; `test_phase15`). Pass `kid` to apply the same rule to `expected_key_id`, which the verifier
    otherwise lets override the enrolled key: MCP and REST pass it (agent-facing; owner decision 2026-11-01). Studio does
    not (`test_v1_wave2_lane1` pins a 200 for a non-enrolled key id there), and the CLI `verify-binder` checks neither."""
    from apps.autopilot.binder_verifier import pinned_signer_key_id
    requested = pub["key_id"] if pub is not None else kid
    if requested is not None and pinned_signer_key_id(root) not in (None, requested):
        raise ValueError("AUTHORITY_PUB_CONFLICTS_WITH_ENROLLED_KEY" if pub is not None else "EXPECTED_KEY_ID_CONFLICTS_WITH_ENROLLED_KEY")


def validate_strict_args(
    params: dict[str, Any], *, required: frozenset[str] = frozenset(), types: dict[str, type] | None = None,
    max_lengths: dict[str, int] | None = None, allow_extra: bool = False,
) -> tuple[dict[str, Any] | None, str]:
    """Validate MCP `tools/call` arguments strictly against JSON-Schema types (never coercing strings to bool)."""
    if (raw_args := params.get("arguments", {}) if "arguments" in params else {}) is None or not isinstance(raw_args, dict):
        return None, "Invalid params: arguments must be a JSON object"
    allowed = types or {}
    if not allow_extra and (extra := sorted(k for k in raw_args if k not in allowed)):
        return None, f"Invalid params: unexpected argument(s) {extra}"
    if missing := sorted(k for k in required if k not in raw_args):
        return None, f"Invalid params: missing required argument(s) {missing}"
    for key, expected in allowed.items():
        if key in raw_args:
            val = raw_args[key]
            if (expected is int and isinstance(val, bool)) or not isinstance(val, expected):
                return None, f"Invalid params: field '{key}' must be {expected.__name__}"
            if max_lengths and key in max_lengths and isinstance(val, str) and len(val) > max_lengths[key]:
                return None, f"Invalid params: field '{key}' exceeds maxLength {max_lengths[key]}"
    return raw_args, ""


def resolve_active_profile_or_alert(gate: Any, alerts: list[str]) -> str:
    """Return active profile, recording charter tamper alerts while letting FileNotFoundError propagate."""
    try:
        return gate.get_active_profile()
    except (PermissionError, ValueError) as exc:
        if (err_alert := f"CHARTER_VERIFICATION_FAILED:{exc}") not in alerts:
            alerts.append(err_alert)
        return "shield"


def verify_binder_request(workspace_root: Path, args: dict[str, Any], *, zip_inputs: bool = True) -> dict[str, Any]:
    """Read-only binder verification; `ok` = request accepted and checked.

    `zip_inputs=False` is the remote surface (`verify_compliance_binder`, advertised with `BINDER_INPUT_SCHEMA`): `.zip`
    paths, `binder_zip_b64` and inline `authority_pub` are refused there, so it accepts only what it advertises.
    `verified` is the verifier's `integrity_ok` (owner decision 2026-10-31: a signature is mandatory only when a key is
    pinned). `authenticated` is True only when a valid signature matched the key named by `pinned_key_source`."""
    from apps.autopilot.binder_verifier import verify_binder_zip
    out: dict[str, Any] = {"ok": False, "verified": False, "authenticated": False, "pinned_key_source": None, "errors": [], "warnings": [], "conformity": CONFORMITY_NOT_CLAIMED}
    root = Path(os.path.realpath(workspace_root))
    try:
        if not isinstance(args, dict):
            raise ValueError("JSON_OBJECT_WITH_BINDER_FIELDS_ONLY_REQUIRED")
        if not zip_inputs:
            extra = sorted(k for k in args if k in BINDER_REQUEST_FIELDS - LEGACY_BINDER_FIELDS and args[k] not in (None, ""))
            if extra:
                raise ValueError(f"FIELD_NOT_SUPPORTED_ON_THIS_SURFACE:{extra[0]}")
            if isinstance(args.get("binder_path"), str) and Path(args["binder_path"].strip()).suffix.lower() == ".zip":
                raise ValueError("PATH_NOT_JSON")  # the remote surface reads `.json` binder documents only, as before
            if isinstance(args.get("binder_json"), str):
                raise ValueError("BINDER_JSON_ENTRIES_OBJECT_REQUIRED")  # advertised as an object only
        kid = args.get("expected_key_id")
        if kid is not None and (not isinstance(kid, str) or not KEY_ID_RE.fullmatch(kid)):
            raise ValueError("EXPECTED_KEY_ID_MUST_BE_32_LOWERCASE_HEX")
        zip_bytes = resolve_binder_zip(root, args)
        pub, pub_source = resolve_authority_pub(root, args)
        if pub is not None and kid is not None and pub["key_id"] != kid:
            raise ValueError("AUTHORITY_PUB_KEY_ID_MISMATCH")
        refuse_repinning(root, pub, kid)  # agent-facing: a key id alone cannot re-pin either
        report = verify_binder_zip(zip_bytes, root, expected_key_id=kid, authority_pub=pub)
    except ValueError as exc:
        return {**out, "errors": [str(exc)]}
    return {**out, **summarize_binder_report(report, root, kid, pub_source)}


def summarize_binder_report(report: dict[str, Any], root: Path, kid: str | None, pub_source: str | None) -> dict[str, Any]:
    from apps.autopilot.binder_verifier import pinned_signer_key_id
    sig, tsr = report.get("manifest_signature") or {}, report.get("rfc3161_timestamp") or {}
    verified, sig_accepted = bool(report.get("integrity_ok")), bool(report.get("manifest_authenticated"))
    authenticated = sig_accepted and sig.get("signer_matches_pinned_key") is True  # the verifier also accepts an unpinned signer
    sig_reason = sig.get("reason") or ("SIGNER_DOES_NOT_MATCH_PINNED_KEY" if sig.get("signer_matches_pinned_key") is False else "")
    errors = [str(report["error"])] if report.get("error") else []
    errors += [f"{key.upper()}_FALSE" for key in ("digests_ok", "chain_binding_ok", "clauses_ok") if report.get(key) is False]
    errors += [f"MANIFEST_SIGNATURE:{sig_reason}"] if sig_reason not in ("", "UNSIGNED") and not sig_accepted else []
    errors += [f"RFC3161_TIMESTAMP:{tsr.get('reason') or 'INVALID'}"] if tsr and not tsr.get("ok") else []
    if not verified and not errors:
        errors.append("SIGNATURE_OR_TIMESTAMP_CHECK_FAILED")
    warnings = [f"ORIGIN_NOT_AUTHENTICATED:{sig.get('reason') or 'NO_PINNED_SIGNER_MATCH'}"] if verified and not authenticated else []
    source = pub_source or ("expected_key_id" if kid else "enrolled" if pinned_signer_key_id(root) is not None else None)
    return {"ok": True, "verified": verified, "authenticated": authenticated, "pinned_key_source": source,
            "errors": [] if verified else errors, "warnings": warnings, "report": report, "conformity": CONFORMITY_NOT_CLAIMED}


def normalize_assessment_metadata(payload: Any) -> Any:
    """A copy of an export with stale `assessment-results.metadata` (`22.0.0`, `Nomos-42` title) emitted as `23.16.2` /
    `CompliAhead OSCAL v1.1.2 Assessment Results`. Other formats and other keys are returned unchanged."""
    meta = payload.get("assessment-results", {}).get("metadata") if isinstance(payload, dict) and isinstance(payload.get("assessment-results"), dict) else None
    if not isinstance(meta, dict):
        return payload
    out = copy.deepcopy(payload)
    meta = out["assessment-results"]["metadata"]
    if meta.get("version") in STALE_METADATA_VERSIONS or "version" not in meta:
        meta["version"] = OSCAL_METADATA_VERSION
    if not isinstance(meta.get("title"), str) or "Nomos-42" in meta["title"] or not meta["title"].strip():
        meta["title"] = OSCAL_METADATA_TITLE
    return out


def repo_checkout_detected(repo_root: Path) -> bool:
    root = Path(os.path.realpath(repo_root))
    return all((root / rel).is_file() and not (root / rel).is_symlink() for rel in REPO_CHECKOUT_MARKERS)


def brand_alignment_report(repo_root: Path) -> dict[str, Any]:
    """The strict 21 + 12 surface check in a checkout (keys unchanged); outside one, nothing is checked and
    `repo_checkout_detected` is False, so missing root manifests are not reported as brand drift."""
    if not repo_checkout_detected(repo_root):
        return {"aligned": False, "checked_count": 0, "extended_checked_count": 0, "mismatches": [], "repo_checkout_detected": False,
                "reason": "REPO_ROOT_PLUGIN_MANIFESTS_ABSENT", "conformity": CONFORMITY_NOT_CLAIMED}
    from bootstrap.brand_sync import verify_brand_surface_alignment
    rep = verify_brand_surface_alignment(Path(repo_root))
    return {"aligned": bool(rep.get("aligned")), "checked_count": int(rep.get("checked_count", 0)),
            "extended_checked_count": int(rep.get("extended_checked_count", 0)), "mismatches": list(rep.get("mismatches", []))}


def unbootstrapped_status(workspace_root: Path) -> dict[str, Any] | None:
    """`compliahead_status` for a workspace without the governance charter: a report, no ledger, nothing written. None otherwise."""
    root = Path(os.path.realpath(workspace_root))
    return None if os.path.lexists(root / CHARTER_REL) else {
        "profile": None, "bootstrapped": False, "conformity": "Conformity: NOT CLAIMED", "alerts": ["WORKSPACE_NOT_BOOTSTRAPPED"],
        "active_lease": [], "missing_files": [CHARTER_REL], "workspace": str(root), "data_dir_created": False}

__all__ = [
    "BINDER_PATH_SUFFIXES", "BINDER_REQUEST_FIELDS", "LEGACY_BINDER_FIELDS", "OSCAL_METADATA_TITLE", "OSCAL_METADATA_VERSION", "brand_alignment_report",
    "decode_binder_zip_b64", "normalize_assessment_metadata", "parse_authority_pub", "refuse_repinning", "repo_checkout_detected", "resolve_authority_pub",
    "resolve_binder_zip", "summarize_binder_report", "unbootstrapped_status", "verify_binder_request",
]
