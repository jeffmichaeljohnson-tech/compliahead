"""Loopback-only and public-HTTPS guarded relay client + keystore pin helpers (`cloud/zk_relay_client.py`)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors, write_regular_file_atomic
from bootstrap.fs_file_lock import exclusive_file_lock
from cloud.https_transport_guard import (
    StrictNoRedirectHandler,
    safe_https_request,
    validate_public_https_url,
)

inferred_anger_or_yelling: bool = False
MAX_RELAY_BYTES = 32_768


def read_regular_text(path_str: str) -> str:
    fp = Path(path_str)
    verify_no_symlink_ancestors(fp)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(fp, flags), "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise PermissionError("INPUT_NOT_REGULAR_FILE")
        raw = fh.read(MAX_RELAY_BYTES + 1)
    if len(raw) > MAX_RELAY_BYTES:
        raise ValueError("INPUT_FILE_TOO_LARGE")
    return raw.decode("utf-8")


def validate_relay_url(relay_url: str, *, enable_network: bool) -> tuple[str, bool]:
    """Return `(base_url, is_loopback)`; refuses private/metadata HTTPS and non-root paths/queries."""
    if not enable_network:
        raise PermissionError("NETWORK_DISABLED_USE_ENABLE_NETWORK")
    raw = relay_url.strip()
    parsed = urllib.parse.urlsplit(raw)
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment or parsed.username or parsed.password:
        raise ValueError("RELAY_URL_MUST_BE_ORIGIN_ONLY")
    base = raw.rstrip("/")
    if parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost", "::1"):
        return base, True
    validate_public_https_url(base, allow_query=False)
    return base, False


def relay_json_request(
    method: str, url: str, body: dict[str, Any] | None = None, write_token: str = "", *, is_loopback: bool = False
) -> dict[str, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if write_token:
        headers["X-ZK-Write-Token"] = write_token
    if not is_loopback:
        status, _, raw = safe_https_request(
            url, method=method, body=data, headers=headers, timeout=10.0,
            max_bytes=MAX_RELAY_BYTES, allow_query=(method == "GET"),
        )
    else:
        opener = urllib.request.OpenerDirector()
        for h in (
            urllib.request.ProxyHandler({}), urllib.request.UnknownHandler(), urllib.request.HTTPHandler(),
            StrictNoRedirectHandler(), urllib.request.HTTPDefaultErrorHandler(), urllib.request.HTTPErrorProcessor(),
        ):
            opener.add_handler(h)
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with opener.open(req, timeout=10) as resp:
                status, raw = int(resp.status), resp.read(MAX_RELAY_BYTES + 1)
        except urllib.error.HTTPError as exc:
            with exc:
                status, raw = int(exc.code), exc.read(MAX_RELAY_BYTES + 1)
    if status < 200 or status >= 300:
        raise ValueError(f"RELAY_HTTP_{status}")
    if len(raw) > MAX_RELAY_BYTES:
        raise ValueError("RELAY_RESPONSE_TOO_LARGE")
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("RELAY_RESPONSE_INVALID")
    return doc


def load_keystore_record(ws_path: Path, sid: str) -> tuple[Path, dict[str, Any]]:
    from cloud.zk_local_bridge import _resolve_anchors_dir

    ks_file = _resolve_anchors_dir(ws_path) / f"zk_pair_{sid}.json"
    verify_no_symlink_ancestors(ks_file, boundary=ws_path)
    if not os.path.lexists(ks_file):
        raise FileNotFoundError(f"KEYSTORE_NOT_FOUND:{sid}")
    doc = json.loads(read_regular_text(str(ks_file)))
    if not isinstance(doc, dict):
        raise ValueError("KEYSTORE_RECORD_INVALID")
    return ks_file, doc


def verify_peer_pub_pin(peer_pub_pem: str, record: dict[str, Any]) -> None:
    pinned = str(record.get("peer_pub_sha256") or "").strip().lower()
    if pinned:
        actual = hashlib.sha256(peer_pub_pem.strip().encode("utf-8")).hexdigest()
        if not hmac.compare_digest(actual, pinned):
            raise PermissionError("PEER_PUB_SHA256_PIN_MISMATCH")


def update_keystore_last_pulled_seq(ws_path: Path, ks_file: Path, seq_no: int) -> None:
    lock_file = ks_file.parent / ".zk_pair.lock"
    verify_no_symlink_ancestors(lock_file, boundary=ws_path)
    with exclusive_file_lock(lock_file, timeout_sec=10.0):
        doc = json.loads(read_regular_text(str(ks_file)))
        doc["last_pulled_seq"] = max(int(doc.get("last_pulled_seq", 0) or 0), int(seq_no))
        write_regular_file_atomic(ks_file, json.dumps(doc, sort_keys=True), executable=False, root_boundary=ws_path)
