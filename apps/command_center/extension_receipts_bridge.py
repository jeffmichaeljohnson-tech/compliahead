"""Browser extension provenance receipts bridge (`compliahead.plane1.provenance.v23`)."""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors, write_regular_file_atomic

inferred_anger_or_yelling: bool = False

EXTENSION_PROVENANCE_SCHEMA = "compliahead.plane1.provenance.v23"
MAX_STORED_RECEIPTS = 500
MAX_STORE_BYTES = 524_288
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SAFE_EVENT_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_FORBIDDEN_PIXEL_KEYS = frozenset({"pixels", "image_b64", "image_data", "data_url", "raw_bytes", "canvas_data", "blob_b64"})


def _receipts_path(workspace_root: Path) -> Path:
    return Path(workspace_root) / ".nomos42_data" / "extension_provenance_receipts.json"


def _read_existing_receipts(workspace_root: Path) -> tuple[list[dict[str, Any]], bool, str]:
    ws = Path(workspace_root).resolve()
    target = _receipts_path(ws)
    try:
        verify_no_symlink_ancestors(target, boundary=ws)
    except PermissionError:
        return [], True, "SYMLINK_OR_NONREGULAR_STORE"
    if not os.path.lexists(target):
        return [], False, ""
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(target, flags), "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                return [], True, "SYMLINK_OR_NONREGULAR_STORE"
            raw = fh.read(MAX_STORE_BYTES + 1)
        if len(raw) > MAX_STORE_BYTES:
            return [], True, "RECEIPT_STORE_OVERSIZED"
        doc = json.loads(raw.decode("utf-8"))
        rows = doc.get("receipts") if isinstance(doc, dict) else None
        if not isinstance(rows, list):
            return [], True, "RECEIPT_STORE_CORRUPT"
        return [r for r in rows if isinstance(r, dict)][:MAX_STORED_RECEIPTS], True, ""
    except (OSError, UnicodeDecodeError, ValueError):
        return [], True, "RECEIPT_STORE_CORRUPT"


def _is_valid_https_origin(origin: str) -> bool:
    if not origin or len(origin) > 200 or any(ch.isspace() or ord(ch) < 32 for ch in origin):
        return False
    u = urlsplit(origin)
    return (
        u.scheme == "https"
        and bool(u.hostname)
        and not u.username
        and not u.password
        and u.path in ("", "/")
        and not u.query
        and not u.fragment
    )


def validate_extension_receipt_bundle(payload: dict[str, Any]) -> tuple[list[dict[str, Any]], str]:
    """Validate an exported `compliahead.plane1.provenance.v23` metadata-only receipt bundle."""
    if not isinstance(payload, dict):
        return [], "INVALID_BUNDLE_OBJECT"
    if payload.get("schema") != EXTENSION_PROVENANCE_SCHEMA:
        return [], "INVALID_RECEIPT_SCHEMA"
    if payload.get("zero_raw_pixels_transmitted") is not True:
        return [], "ZERO_RAW_PIXELS_ATTESTATION_REQUIRED"
    raw_list = payload.get("receipts")
    if not isinstance(raw_list, list) or len(raw_list) > MAX_STORED_RECEIPTS:
        return [], "INVALID_RECEIPTS_LIST"
    cleaned: list[dict[str, Any]] = []
    for item in raw_list:
        if not isinstance(item, dict):
            return [], "RECEIPT_ITEM_MUST_BE_OBJECT"
        if any(str(k).strip().lower() in _FORBIDDEN_PIXEL_KEYS for k in item):
            return [], "RAW_PIXEL_PAYLOAD_REJECTED"
        if any(isinstance(v, str) and "data:image/" in v.lower() for v in item.values()):
            return [], "RAW_PIXEL_PAYLOAD_REJECTED"
        event_type = str(item.get("event_type", "")).strip()
        studio_domain = str(item.get("studio_domain", "")).strip().lower()
        sha_hex = str(item.get("sha256_hex", "") or "").strip().lower()
        if not _SAFE_EVENT_RE.fullmatch(event_type):
            return [], "INVALID_EVENT_TYPE"
        if not studio_domain or len(studio_domain) > 128 or "/" in studio_domain or "\x00" in studio_domain:
            return [], "INVALID_STUDIO_DOMAIN"
        if sha_hex and not _HEX64_RE.fullmatch(sha_hex):
            return [], "INVALID_SHA256_HEX"
        entry: dict[str, Any] = {
            "event_type": event_type,
            "studio_domain": studio_domain,
            "sha256_hex": sha_hex,
        }
        ts = item.get("timestamp_ms")
        if isinstance(ts, int) and not isinstance(ts, bool) and ts >= 0:
            entry["timestamp_ms"] = ts
        elif isinstance(ts, str) and len(ts) <= 40:
            entry["timestamp_ms"] = ts
        origin = item.get("url_origin")
        if isinstance(origin, str) and origin.strip():
            if not _is_valid_https_origin(origin.strip()):
                return [], "INVALID_URL_ORIGIN"
            entry["url_origin"] = origin.strip()
        cleaned.append(entry)
    return cleaned, ""


def load_extension_receipts(workspace_root: Path) -> dict[str, Any]:
    items, present, err = _read_existing_receipts(workspace_root)
    out: dict[str, Any] = {
        "schema": EXTENSION_PROVENANCE_SCHEMA,
        "zero_raw_pixels_transmitted": True,
        "storage_present": present,
        "count": len(items),
        "receipts": items,
    }
    if err:
        out["store_error"] = err
    return out


def ingest_extension_receipts(workspace_root: Path, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    ws = Path(workspace_root).resolve()
    target = _receipts_path(ws)
    try:
        verify_no_symlink_ancestors(target, boundary=ws)
    except PermissionError:
        return 403, {"ok": False, "error": "SYMLINK_STORAGE_REJECTED"}
    incoming, err = validate_extension_receipt_bundle(payload)
    if err:
        return 400, {"ok": False, "error": err}
    existing, _, read_err = _read_existing_receipts(ws)
    if read_err:
        return 409, {"ok": False, "error": read_err}
    seen = {
        (r.get("event_type"), r.get("studio_domain"), r.get("sha256_hex"), str(r.get("timestamp_ms", "")))
        for r in existing
    }
    merged = list(existing)
    added = 0
    for rec in incoming:
        key = (rec.get("event_type"), rec.get("studio_domain"), rec.get("sha256_hex"), str(rec.get("timestamp_ms", "")))
        if key not in seen:
            seen.add(key)
            merged.append(rec)
            added += 1
    merged = merged[-MAX_STORED_RECEIPTS:]
    doc = {"schema": EXTENSION_PROVENANCE_SCHEMA, "zero_raw_pixels_transmitted": True, "receipts": merged}
    write_regular_file_atomic(target, json.dumps(doc, indent=2, sort_keys=True) + "\n", root_boundary=ws)
    return 200, {
        "ok": True,
        "schema": EXTENSION_PROVENANCE_SCHEMA,
        "ingested": added,
        "total": len(merged),
        "receipts": merged[-25:],
    }


def dispatch_extension_receipts_get(studio: Any, route: str) -> tuple[int, dict[str, str], bytes] | None:
    if route == "/api/extension/provenance-receipts":
        return studio._safe_json(load_extension_receipts(studio.workspace_root))
    return None


def dispatch_extension_receipts_post(studio: Any, route: str, payload: dict[str, Any]) -> tuple[int, dict[str, str], bytes] | None:
    if route == "/api/extension/provenance-receipts":
        code, body = ingest_extension_receipts(studio.workspace_root, payload)
        return studio._safe_json(body, code)
    return None
