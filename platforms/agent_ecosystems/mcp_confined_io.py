"""Confined regular-file reads, binder packing, and read-only readiness/brand summaries for MCP Apps."""

from __future__ import annotations

import base64
import binascii
import errno
import io
import os
import re
import stat
import zipfile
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
READINESS_FILES: dict[str, str] = {
    "requirements_lock": "governance/REQUIREMENTS_LOCK.json",
    "authority_pub": "governance/fim_authority_pub.json",
    "mcp_registry": "platforms/mcp_registry/server.json",
}
ENROLLED_AUTHORITY_PUB_REL: str = ".nomos42_data/anchors/fim_authority_pub.json"


def _utf8_ok(text: str) -> bool:
    return text.encode("utf-8", "replace").decode("utf-8") == text  # False for lone surrogates


def _open_confined(base: Path, rel_parts: tuple[str, ...]) -> int:
    """Open `base/<parts>` without following symlinks or directory junctions along any component."""
    if os.name == "nt" or not hasattr(os, "O_DIRECTORY"):
        cur = base
        is_junc = getattr(os.path, "isjunction", lambda _p: False)
        for part in rel_parts[:-1]:
            cur = cur / part
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode) or is_junc(cur):
                raise OSError(errno.ELOOP, "symlink or junction", str(cur))
            if not stat.S_ISDIR(st.st_mode):
                raise OSError(errno.ENOTDIR, "not a directory", str(cur))
        leaf = cur / rel_parts[-1]
        lst = os.lstat(leaf)
        if stat.S_ISLNK(lst.st_mode) or is_junc(leaf):
            raise OSError(errno.ELOOP, "symlink", str(leaf))
        if stat.S_ISDIR(lst.st_mode):
            raise OSError(errno.EISDIR, "is a directory", str(leaf))
        fd = os.open(leaf, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        try:
            fst = os.fstat(fd)
            if (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino):
                raise OSError(errno.ELOOP, "replaced during open", str(leaf))
        except BaseException:
            os.close(fd)
            raise
        return fd
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    dir_flag = os.O_DIRECTORY
    fd = os.open(base, os.O_RDONLY | dir_flag)
    try:
        for part in rel_parts[:-1]:
            nxt = os.open(part, os.O_RDONLY | dir_flag | nofollow, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return os.open(
            rel_parts[-1],
            os.O_RDONLY | nofollow | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0),
            dir_fd=fd,
        )
    finally:
        os.close(fd)


def read_confined_json_bytes(
    workspace_root: Path,
    raw_path: Any,
    *,
    max_bytes: int,
    suffixes: tuple[str, ...] = (".json",),
) -> bytes:
    """Read a regular, non-symlink, single-link file (suffix in `suffixes`) inside the workspace."""
    if not isinstance(raw_path, str) or not raw_path.strip() or "\x00" in raw_path or len(raw_path) > MAX_PATH_CHARS or not _utf8_ok(raw_path):
        raise ValueError("PATH_INVALID")
    base = Path(os.path.realpath(workspace_root))
    cand = Path(raw_path.strip())
    if ".." in cand.parts:
        raise ValueError("PATH_TRAVERSAL_REJECTED")
    full = Path(os.path.normpath(cand if cand.is_absolute() else base / cand))
    if base not in full.parents:
        raise ValueError("PATH_ESCAPES_WORKSPACE")
    if os.path.realpath(full) != str(full):
        raise ValueError("PATH_SYMLINK_REJECTED")
    if full.suffix.lower() not in suffixes:
        raise ValueError("PATH_NOT_JSON")
    try:
        fd = _open_confined(base, full.relative_to(base).parts)
    except FileNotFoundError:
        raise ValueError("PATH_NOT_FOUND") from None
    except OSError as exc:
        codes = {
            errno.ELOOP: "PATH_SYMLINK_REJECTED",
            errno.ENOTDIR: "PATH_COMPONENT_NOT_A_DIRECTORY",
            errno.EISDIR: "PATH_NOT_SINGLE_LINK_REGULAR_FILE",
        }
        raise ValueError(codes.get(exc.errno, f"PATH_UNREADABLE:{type(exc).__name__}")) from None
    try:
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
    """The verifier's own strict loader (UTF-8 only, no NaN/Infinity)."""
    from apps.autopilot.binder_verifier import _load_json

    try:
        return _load_json(raw)
    except ValueError:
        raise ValueError("JSON_UNPARSEABLE") from None


def pack_binder_entries(doc: Any) -> bytes:
    """Pack `{"entries": {name: base64}}` into an in-memory STORED ZIP for `verify_binder_zip`."""
    entries = doc.get("entries") if isinstance(doc, dict) else None
    if not isinstance(entries, dict) or not entries:
        raise ValueError("BINDER_JSON_ENTRIES_OBJECT_REQUIRED")
    if len(entries) > MAX_BINDER_ENTRIES:
        raise ValueError("BINDER_JSON_TOO_MANY_ENTRIES")
    buf = io.BytesIO()
    total = 0
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        for name, value in sorted(entries.items()):
            if (
                not name
                or len(name) > 512
                or not _utf8_ok(name)
                or name.startswith("/")
                or name.endswith("/")
                or any(c in name for c in "\\\x00")
                or ".." in name.split("/")
            ):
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
    """Read and validate a confined ES256 public key document."""
    from engine.ledger_verify import normalize_authority_pub

    doc = _strict_json(read_confined_json_bytes(root, rel, max_bytes=MAX_AUTHORITY_PUB_BYTES))
    try:
        return normalize_authority_pub(doc)
    except (TypeError, KeyError, ValueError):
        raise ValueError("AUTHORITY_PUB_INVALID") from None


def verify_binder_payload(workspace_root: Path, args: dict[str, Any]) -> dict[str, Any]:
    """Remote `verify_compliance_binder` using `.json` path or `binder_json` only."""
    from platforms.agent_ecosystems.mcp_binder_io import verify_binder_request

    return verify_binder_request(workspace_root, args, zip_inputs=False)


def brand_alignment_summary(repo_root: Path = INSTALL_ROOT) -> dict[str, Any]:
    """Read-only brand surface alignment summary."""
    from platforms.agent_ecosystems.mcp_binder_io import brand_alignment_report

    return brand_alignment_report(Path(repo_root))


def readiness_summary(workspace_root: Path) -> dict[str, Any]:
    """Pure read-only inspection: never constructs the WORM ledger and never creates `.nomos42_data`."""
    root = Path(os.path.realpath(workspace_root))
    docs: dict[str, Any] = dict.fromkeys(("requirements_lock", "mcp_registry"))
    missing: list[str] = []
    invalid: list[str] = []
    for key in docs:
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
    count = len(reqs) if isinstance(reqs, list) else 0
    name = reg if isinstance(reg, str) else ""
    return {
        "ok": count > 0 and bool(name),
        "requirements_count": count,
        "authority_key_enrolled": key_ok(ENROLLED_AUTHORITY_PUB_REL),
        "authority_pub_published": key_ok(READINESS_FILES["authority_pub"]),
        "mcp_registry_name": name,
        "missing_files": missing,
        "invalid_files": invalid,
        "conformity": CONFORMITY_NOT_CLAIMED,
    }
