"""
Shared Low-Level Helpers for V1 Deterministic JSON Subcommands (`bootstrap/cli_v1_helpers.py`).

Extracted from `bootstrap/cli_v1_commands.py` so both modules stay well below the `<= 380` LOC budget
while preserving all deterministic JSON emission, bounded regular-file reads, strict JSON parsing,
and P-256 authority coordinate normalization invariants.
"""

from __future__ import annotations

import base64, hashlib, importlib, json, os, re, stat, sys  # noqa: E401
from pathlib import Path
from typing import Any

inferred_anger_or_yelling: bool = False

EXIT_PASS, EXIT_REFUSED = 0, 2
MAX_INPUT_BYTES = 8 * 1024 * 1024
MAX_ARTIFACT_BYTES = 1024 * 1024 * 1024
STATIC_DIR = Path(__file__).resolve().parents[1] / "apps" / "command_center" / "static"
AUDITOR_HTML_NAME = "CompliAhead_Stage2_Offline_Auditor_Verifier.html"
PIN_REL = Path(".nomos42_data") / "anchors" / "fim_authority_pub.json"
STATUS_SIGNED, STATUS_UNSIGNED, STATUS_FAIL = "SIGNED_INTEGRITY_VERIFIED", "UNSIGNED_INTEGRITY_ONLY", "INTEGRITY_NOT_VERIFIED"
_HEX64, _KEY_ID = re.compile(r"\A[0-9a-f]{64}\Z"), re.compile(r"\A[0-9a-f]{32}\Z")
_SELF_TEST_DIGEST = hashlib.sha256(b"COMPLIAHEAD-RFC3161-SELF-TEST-V1").digest()


class CliRefusal(ValueError):
    """A validation or verification refusal, printed as `{"ok": false, "refusal": ...}` with exit code 2."""


def _emit(doc: dict[str, Any], ok: bool) -> int:
    sys.stdout.write(json.dumps({**doc, "ok": bool(ok)}, indent=2, sort_keys=True, ensure_ascii=True) + "\n")
    return EXIT_PASS if ok else EXIT_REFUSED


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _read_regular(raw_path: str, limit: int = MAX_INPUT_BYTES) -> bytes:
    """Read at most `limit` bytes from a regular file; symlinks, FIFOs and devices are refused without blocking."""
    if os.path.lexists(raw_path) and stat.S_ISLNK(os.lstat(raw_path).st_mode):
        raise CliRefusal("INPUT_NOT_REGULAR_FILE")
    try:
        fd = os.open(raw_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    except OSError as exc:
        raise CliRefusal(f"INPUT_UNREADABLE:{type(exc).__name__}") from exc
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise CliRefusal("INPUT_NOT_REGULAR_FILE")
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise CliRefusal("INPUT_TOO_LARGE")
    return data


def _json_obj(value: str | None, what: str) -> dict[str, Any]:
    """Inline JSON object text (starting `{`) or a path to a file holding one; duplicate keys and NaN are refused."""
    if not value:
        raise CliRefusal(f"{what}_REQUIRED")
    raw = value.encode("utf-8") if value.lstrip().startswith("{") else _read_regular(value)
    try:
        return importlib.import_module("cloud.zk_companion_relay").strict_json_object(raw)
    except ValueError as exc:
        raise CliRefusal(f"{what}_JSON_INVALID:{exc}") from exc


def _secret(value: str | None) -> str:
    """`-` reads the secret from stdin so it stays out of the process list."""
    return sys.stdin.readline().strip() if value == "-" else str(value or "")


def _digest(hex_text: str | None) -> bytes:
    text = str(hex_text or "").strip().lower()
    if not _HEX64.fullmatch(text):
        raise CliRefusal("DIGEST_HEX_MUST_BE_64_HEX")
    return bytes.fromhex(text)


def _tsa_view(check: dict[str, Any]) -> dict[str, Any]:
    """Serial and nonce as decimal strings: RFC 3161 allows 160+ bit values that a JSON number cannot carry."""
    return {k: (str(v) if k in ("serial_number", "nonce") and v is not None else v) for k, v in check.items()}


def binder_verification_status(result: dict[str, Any]) -> str:
    """The offline HTML verifier's three-state label for a `verify_binder_zip` result."""
    if not result.get("integrity_ok"):
        return STATUS_FAIL
    return STATUS_SIGNED if result.get("manifest_authenticated") else STATUS_UNSIGNED


def normalize_cli_authority_pub(raw_value: str, expected_key_id: str = "") -> tuple[dict[str, str], str]:
    """Parse and validate `--authority-pub` JSON/file into `({"alg": "ES256", "qx": ..., "qy": ..., "key_id": ...}, key_id)`."""
    pub = _json_obj(raw_value, "AUTHORITY_PUB")
    qx, qy = str(pub.get("qx", "")).lower(), str(pub.get("qy", "")).lower()
    if pub.get("alg") not in (None, "", "ES256") or not (_HEX64.fullmatch(qx) and _HEX64.fullmatch(qy)):
        raise CliRefusal("AUTHORITY_PUB_COORDINATES_INVALID")
    pub_kid = importlib.import_module("engine.p256_verify").p256_key_id(qx, qy)
    if pub.get("key_id") not in (None, "", pub_kid) or (expected_key_id and expected_key_id != pub_kid):
        raise CliRefusal("AUTHORITY_PUB_KEY_ID_MISMATCH")
    return {"alg": "ES256", "qx": qx, "qy": qy, "key_id": pub_kid}, pub_kid


def tree_fingerprint(root: Path) -> tuple[tuple[str, int, int, int], ...] | None:
    """`None` when `root` is absent, else `(relative path, size, mtime_ns, mode)` for `root` and every entry below it.
    Symlinks are recorded, never followed. Two equal fingerprints mean nothing below `root` was created, removed or rewritten."""
    if not os.path.lexists(root):
        return None
    entries = [str(root)]
    if os.path.isdir(root) and not os.path.islink(root):
        entries += [os.path.join(d, n) for d, dirs, files in os.walk(root) for n in (*dirs, *files)]
    return tuple(sorted((os.path.relpath(p, root), (st := os.lstat(p)).st_size, st.st_mtime_ns, st.st_mode) for p in entries))


def rehearse_signed_updater_manifest(scratch: Path, artifact: Path, version: str) -> list[str]:
    """Offline rehearsal of `updater-manifest --build` and `--verify`: sign `latest.json` over `artifact` with a throwaway
    P-256 key created inside `scratch` (a private temporary directory), then verify it the way the updater does.

    openssl runs with `scratch/signer` as its root, because `clean_subproc_env(root)` creates `root/.nomos42_data/tmp`;
    passing the real workspace would leave that directory behind. Returns `[]` on success or one failure code, never raises
    for a refusal. The key is synthetic: this proves the build/verify path, not any release credential."""
    bld, uv = (importlib.import_module(f"apps.desktop_shell.updater_{n}") for n in ("manifest_builder", "verifier"))
    scratch, artifact = Path(scratch), Path(artifact)
    try:
        (signer := scratch / "signer").mkdir(mode=0o700)
        with os.fdopen(os.open(key := scratch / "updater_fixture_key.pem", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as fh:
            fh.write(importlib.import_module("bootstrap.authority_signer").generate_private_pem(signer))
        res = bld.build_signed_updater_manifest(
            version=version, pub_date="2026-01-01T00:00:00Z", notes="offline fixture rehearsal", workspace_root=signer, key_file=key,
            artifacts={"darwin-aarch64": (artifact, f"https://compliahead.org/releases/{artifact.name}")}, output_path=scratch / "latest.json")
        uv.verify_update((scratch / "latest.json").read_bytes(), "darwin-aarch64", artifact.read_bytes(), "0.0.0", res["authority_pub"])
    except Exception as exc:  # noqa: BLE001 - openssl missing or timed out, signing refused, self-check failed: all fail the rehearsal
        return [f"UPDATER_FIXTURE_REHEARSAL_FAILED:{type(exc).__name__}:{str(exc)[:120]}"]
    return []


__all__ = [
    "AUDITOR_HTML_NAME", "EXIT_PASS", "EXIT_REFUSED", "MAX_ARTIFACT_BYTES", "MAX_INPUT_BYTES", "PIN_REL", "STATIC_DIR",
    "STATUS_FAIL", "STATUS_SIGNED", "STATUS_UNSIGNED", "CliRefusal", "_HEX64", "_KEY_ID", "_SELF_TEST_DIGEST", "_b64",
    "_digest", "_emit", "_json_obj", "_read_regular", "_secret", "_tsa_view", "binder_verification_status",
    "normalize_cli_authority_pub", "rehearse_signed_updater_manifest", "tree_fingerprint",
]
