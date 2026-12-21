#!/opt/homebrew/bin/python3 -I
"""
Nomos-42 1-Command Owner Protected-Path Wiring & Audit Hardening Installer (`patches/apply_protected_wiring.py`).
Because `IMMUTABLE_PROTECTED_PREFIXES` (`nomos`, `engine/`, `scripts/hooks/`, `.agents/`, `.claude-plugin/`, `.mcp.json`)
are WORM-protected against autonomous agent writes, this verified script allows the Human Owner to apply the staged
`v23.0` entrypoints, root plugin/marketplace/MCP manifests and `CLAUDE-AUD-01`/`03` + `OPUS-F74-08` fixes in one
atomic terminal command and immediately seal a new WORM checkpoint (ledger event `OWNER_V23_PROTECTED_WIRING_SEAL`;
owner TTY seal 3, `PROTECTED_WIRING_V23`, in `governance/STAGE_PROMOTION_AND_CUTOVER_CHECKLIST.json`).
The CLI apply needs an interactive console and the printed `APPLY-WIRING-XXXXXXXX` token typed at `/dev/tty` (`CONIN$` on
win32); `--verify-only` is read-only. Unknown arguments are refused, so a mistyped `--verify-only` never applies.
"""

from __future__ import annotations

import ast
import contextlib
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any, Callable

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

inferred_anger_or_yelling: bool = False

STAGED_DIR = Path(__file__).resolve().parent / "staged"
SEAL_EVENT = "OWNER_V23_PROTECTED_WIRING_SEAL"

WIRING_TARGETS: tuple[tuple[str, str, int], ...] = (
    ("ledger_verify.py", "engine/ledger_verify.py", 0o600),
    ("integrity_ledger_v23.py", "engine/integrity_ledger.py", 0o600),
    ("stop_gate_v23.py", "scripts/hooks/stop_gate.py", 0o700),
    ("nomos_v23.py", "nomos", 0o700),
    ("SKILL_v23.md", ".agents/plugins/nomos42/skills/ai-governance-architect/SKILL.md", 0o600),
    ("SKILL_v23.md", ".claude/skills/ai-governance-architect/SKILL.md", 0o600),
    ("claude_plugin_v23.json", ".claude-plugin/plugin.json", 0o600),
    ("claude_marketplace_v23.json", ".claude-plugin/marketplace.json", 0o600),
    ("mcp_root_v23.json", ".mcp.json", 0o600),
)

# A macOS home, or a Windows profile with either separator and any case (NTFS paths are case-insensitive).
HOST_PATH_RE = re.compile(r"/Users/|(?i:\b[a-z]:[\\/]users[\\/])")
LEGACY_MARKERS: tuple[str, ...] = ("22.0.0", "nomos42")  # the v22 root plugin identity these manifests replace
VERSIONED_JSON: frozenset[str] = frozenset({"claude_plugin_v23.json", "claude_marketplace_v23.json"})
CURRENT_VERSION = "23.16.2"


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len({k for k, _ in pairs}) != len(pairs):
        raise ValueError("DUPLICATE_JSON_KEY")  # a parser keeps the last value; a reviewer may read the first
    return dict(pairs)


def _no_constant(name: str) -> Any:
    raise ValueError(f"NON_JSON_CONSTANT:{name}")  # NaN / Infinity: Python accepts them, JSON.parse does not


def _json_strings(node: Any) -> list[str]:
    """Every decoded key and string value in a parsed JSON document."""
    if isinstance(node, dict):
        return [s for k, v in node.items() for s in (str(k), *_json_strings(v))]
    if isinstance(node, list):
        return [s for v in node for s in _json_strings(v)]
    return [node] if isinstance(node, str) else []


def _is_machine_path(value: str) -> bool:
    """A literal absolute or home-relative path (POSIX, drive letter, UNC, `~`) that resolves on one host only."""
    return value.startswith(("/", "~", "\\\\")) or re.match(r"[A-Za-z]:[\\/]", value) is not None


def _servers_ok(servers: Any) -> bool:
    return isinstance(servers, dict) and bool(servers) and all(
        isinstance(s, dict) and isinstance(s.get("command"), str) and isinstance(s.get("args", []), list)
        and all(isinstance(a, str) for a in s.get("args", [])) for s in servers.values())


def _json_shape_ok(staged_name: str, doc: Any) -> bool:
    """The minimum each installed manifest needs to be read at all: a top-level object with its required members."""
    if not isinstance(doc, dict):
        return False
    if staged_name == "claude_plugin_v23.json":  # custom component paths are plugin-relative and start with "./"
        skills = doc.get("skills", [])
        skills = [skills] if isinstance(skills, str) else skills if isinstance(skills, list) else [None]
        return (isinstance(doc.get("name"), str) and bool(doc["name"]) and ("mcpServers" not in doc or _servers_ok(doc["mcpServers"]))
                and all(isinstance(s, str) and s.startswith("./") and ".." not in s.split("/") for s in skills))
    if staged_name == "claude_marketplace_v23.json":
        plugins = doc.get("plugins")
        return isinstance(plugins, list) and bool(plugins) and all(isinstance(p, dict) and isinstance(p.get("name"), str) and "source" in p for p in plugins)
    if staged_name == "mcp_root_v23.json":
        return _servers_ok(doc.get("mcpServers"))
    return True


def _json_violations(staged_name: str, text: str) -> list[str]:
    """Fail closed on JSON that is not strict (BOM, duplicate key, NaN/Infinity), the wrong shape, a host path in any decoded
    key or string or a literal absolute MCP command/argument, or (plugin/marketplace) a version other than 23.16.2 or a
    v22 `nomos42` legacy string (both reported as STALE_VERSION)."""
    try:
        doc = json.loads(text, object_pairs_hook=_unique_keys, parse_constant=_no_constant)
    except ValueError:  # JSONDecodeError (a BOM included), a duplicate key or a non-JSON constant
        return [f"JSON_PARSE_ERROR:{staged_name}"]
    if not _json_shape_ok(staged_name, doc):
        return [f"JSON_SHAPE_ERROR:{staged_name}"]
    strings, out = _json_strings(doc), []
    servers = doc.get("mcpServers", {}).values() if staged_name in ("mcp_root_v23.json", "claude_plugin_v23.json") else ()
    launch = [v for s in servers for v in (s["command"], *s.get("args", []))]
    if any(HOST_PATH_RE.search(s) for s in strings) or any(_is_machine_path(v) for v in launch):
        out.append(f"HOST_PATH_LEAK:{staged_name}")
    if staged_name in VERSIONED_JSON:
        entries = doc["plugins"] if staged_name == "claude_marketplace_v23.json" else [doc]
        if any(p.get("version") != CURRENT_VERSION for p in entries) or any(m in s.casefold() for m in LEGACY_MARKERS for s in strings):
            out.append(f"STALE_VERSION:{staged_name}")
    return out


def verify_staged_bundle(staged_dir: Path | None = None) -> dict[str, Any]:
    """Statically verify every staged file (regular single-link file, UTF-8, AST syntax, <= 380 LOC cap on core Python,
    YAML frontmatter, JSON hygiene)."""
    s_dir = Path(staged_dir or STAGED_DIR).resolve()
    violations: list[str] = []
    checked: list[dict[str, Any]] = []
    for staged_name, dest_rel, mode in WIRING_TARGETS:
        src = s_dir / staged_name
        if not os.path.lexists(src):
            violations.append(f"MISSING_STAGED_FILE:{staged_name}")
            continue
        st = os.lstat(src)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:  # a symlink or hardlink could change what is installed
            violations.append(f"STAGED_FILE_NOT_REGULAR:{staged_name}")
            continue
        raw = src.read_bytes()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            violations.append(f"NOT_UTF8:{staged_name}")
            continue
        loc = len(text.splitlines())
        if dest_rel.startswith("engine/") and loc > 380:
            violations.append(f"ENGINE_LOC_EXCEEDED:{dest_rel}:{loc}>380")
        if staged_name.endswith(".py"):
            try:
                ast.parse(text, filename=staged_name)
            except SyntaxError as exc:
                violations.append(f"SYNTAX_ERROR:{staged_name}:{exc}")
        if staged_name.endswith(".md") and not text.startswith("---\nname: ai-governance-architect\n"):
            violations.append(f"INVALID_SKILL_FRONTMATTER:{staged_name}")
        if staged_name.endswith(".json"):
            violations.extend(_json_violations(staged_name, text))
        checked.append({"staged": staged_name, "destination": dest_rel, "loc": loc, "mode_octal": oct(mode), "sha256": hashlib.sha256(raw).hexdigest()})

    return {"valid": not violations, "files_verified": len(checked), "violations": violations, "targets": checked}


def confirmation_token(check: dict[str, Any]) -> str:
    """Binds the owner's typed confirmation to every destination and the exact staged bytes verified for it."""
    joined = "|".join(f"{t['destination']}:{t['sha256']}" for t in check["targets"])
    return "APPLY-WIRING-" + hashlib.sha256(joined.encode("utf-8")).hexdigest()[:8].upper()


def authority_pub_path(ws: Path) -> Path:
    return ws / ".nomos42_data" / "anchors" / "fim_authority_pub.json"


def preflight_authority_signer(ws: Path, signer: Callable[[bytes], str]) -> None:
    """Prove `signer` matches the enrolled key before any protected path is written (domain `WIRING-PREFLIGHT`)."""
    from engine.p256_verify import authority_message, normalize_authority_pub, verify_authority_sig

    pub = normalize_authority_pub(json.loads(authority_pub_path(ws).read_text(encoding="utf-8")))
    message = authority_message("WIRING-PREFLIGHT", pub["key_id"], os.path.realpath(ws))
    if not verify_authority_sig(pub, message, signer(message)):
        raise PermissionError("WIRING_AUTHORITY_SIGNER_MISMATCH: signer does not match fim_authority_pub.json")


def apply_protected_wiring(target_root: Path | None = None, *, authority_signer: Callable[[bytes], str] | None = None,
                           confirmed_token: str | None = None) -> dict[str, Any]:
    """Atomically install the staged v23 protected-path updates into `target_root` and seal a WORM FIM checkpoint
    (ledger event `SEAL_EVENT`). An enrolled workspace needs a matching `authority_signer`; a missing or mismatched signer,
    or a bundle whose `confirmation_token` no longer equals `confirmed_token`, is refused before any write. Missing parents
    are created 0o755; a symlinked or non-directory parent, a non-regular destination and staged bytes changed after
    verification are refused. On failure every written destination is restored (bytes and mode, or removed) and created
    directories are removed; a restore that fails raises WIRING_ROLLBACK_INCOMPLETE, chained to the original error."""
    ws = Path(target_root or ROOT).resolve()
    if authority_signer is not None and not callable(authority_signer):
        raise TypeError("WIRING_AUTHORITY_SIGNER_NOT_CALLABLE")
    if os.path.lexists(authority_pub_path(ws)):
        if authority_signer is None:
            raise PermissionError("WIRING_AUTHORITY_SIGNER_REQUIRED: workspace has an enrolled fim_authority_pub.json")
        preflight_authority_signer(ws, authority_signer)
    check = verify_staged_bundle()
    if not check["valid"]:
        raise RuntimeError(f"Staged bundle failed pre-flight verification: {check['violations']}")
    if confirmed_token is not None and confirmed_token != confirmation_token(check):
        raise PermissionError("WIRING_BUNDLE_CHANGED_SINCE_CONFIRMATION: nothing was written")
    verified = {t["staged"]: t["sha256"] for t in check["targets"]}
    from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors, write_regular_file_atomic
    for _, dest_rel, _ in WIRING_TARGETS:  # refuse symlinked destinations or ancestors before writing anything
        dst = ws / dest_rel
        verify_no_symlink_ancestors(dst, boundary=ws)
        if os.path.lexists(dst) and not stat.S_ISREG(os.lstat(dst).st_mode):
            raise PermissionError(f"WIRING_DESTINATION_NOT_REGULAR_FILE:{dest_rel}")
        for anc in dst.relative_to(ws).parents:  # an existing ancestor that is a file would only fail mid-write
            if str(anc) != "." and os.path.lexists(ws / anc) and not stat.S_ISDIR(os.lstat(ws / anc).st_mode):
                raise PermissionError(f"WIRING_PARENT_NOT_DIRECTORY:{anc.as_posix()}")
    prior: dict[Path, tuple[bytes, int] | None] = {
        d: (d.read_bytes(), stat.S_IMODE(os.lstat(d).st_mode)) if os.path.lexists(d) else None
        for d in (ws / rel for _, rel, _ in WIRING_TARGETS)}
    applied: list[str] = []
    touched: list[Path] = []
    created_dirs: list[Path] = []
    try:
        for staged_name, dest_rel, mode in WIRING_TARGETS:
            dst = ws / dest_rel
            raw = (STAGED_DIR / staged_name).read_bytes()
            if hashlib.sha256(raw).hexdigest() != verified[staged_name]:
                raise PermissionError(f"WIRING_STAGED_FILE_CHANGED_AFTER_VERIFY:{staged_name}")
            _make_parent_dirs(dst, ws, created_dirs)
            payload = _render_wiring_payload(staged_name, dest_rel, prior[dst][0] if prior[dst] is not None else None, raw)
            touched.append(dst)
            write_regular_file_atomic(dst, payload, executable=bool(mode & 0o100), root_boundary=ws)
            if stat.S_IMODE(os.lstat(dst).st_mode) != mode:
                os.chmod(dst, mode)
            applied.append(dest_rel)
        from engine.integrity_ledger import PersistentWormLedgerFIM
        anchor = PersistentWormLedgerFIM(ws, authority_signer=authority_signer).create_checkpoint(event_type=SEAL_EVENT)
    except BaseException:
        missed = _rollback(ws, prior, touched, created_dirs, write_regular_file_atomic)
        if missed:
            raise RuntimeError(f"WIRING_ROLLBACK_INCOMPLETE:{missed}")  # the original error stays as __context__
        raise
    return {"status": "WIRING_APPLIED_AND_SEALED", "applied_paths": applied, "anchor": anchor}


def _rollback(ws: Path, prior: dict[Path, tuple[bytes, int] | None], touched: list[Path], created: list[Path],
              writer: Callable[..., None]) -> list[str]:
    """Restore each touched destination (bytes and mode, or removal), remove created dirs deepest first (a non-empty one is
    kept), and return the destinations a restore missed."""
    missed: list[str] = []
    for dst in dict.fromkeys(touched):
        saved = prior[dst]
        try:
            if saved is not None:
                writer(dst, saved[0], root_boundary=ws)
                os.chmod(dst, saved[1])
            elif os.path.lexists(dst):
                os.unlink(dst)
        except OSError:
            missed.append(dst.relative_to(ws).as_posix())
    for made in reversed(created):
        with contextlib.suppress(OSError):
            os.rmdir(made)
    return missed


def _make_parent_dirs(dst: Path, ws: Path, created: list[Path]) -> None:
    """Create each missing parent of `dst` under `ws` as a real 0o755 directory (never through a symlink)."""
    cur = ws
    for part in dst.relative_to(ws).parts[:-1]:
        cur = cur / part
        if os.path.lexists(cur):
            if not stat.S_ISDIR(os.lstat(cur).st_mode):  # lstat: a symlink to a directory is refused too
                raise PermissionError(f"WIRING_PARENT_NOT_DIRECTORY:{cur.relative_to(ws).as_posix()}")
            continue
        os.mkdir(cur, 0o755)
        created.append(cur)
        # mkdir applies the umask (0o077 under main); where lchmod exists, a swapped-in symlink is never followed
        os.chmod(cur, 0o755, follow_symlinks=os.chmod not in os.supports_follow_symlinks)


def _render_wiring_payload(staged_name: str, dest_rel: str, prior_bytes: bytes | None, raw: bytes | None = None) -> bytes:
    """Preserve Win32 lock/TTY transforms when already applied on disk or when running on Windows."""
    raw = (STAGED_DIR / staged_name).read_bytes() if raw is None else raw
    win32_host = sys.platform == "win32" or os.name == "nt"
    if dest_rel == "engine/integrity_ledger.py":
        from patches.staged.integrity_ledger_v23_win32_lock import MARKER as il_marker, render_win32_safe_integrity_ledger
        if win32_host or (prior_bytes is not None and il_marker.encode("utf-8") in prior_bytes):
            return render_win32_safe_integrity_ledger(raw.decode("utf-8")).encode("utf-8")
    elif dest_rel == "nomos":
        from patches.staged.stepup_review_v23_win32_tty import NEW_OPEN as tty_marker, transform_nomos_win32_tty
        if win32_host or (prior_bytes is not None and tty_marker.encode("utf-8") in prior_bytes):
            return transform_nomos_win32_tty(raw.decode("utf-8")).encode("utf-8")
    return raw


def read_authority_key_pem(key_path: Path, ws: Path) -> bytes:
    """Read a 0600, user-owned, regular PEM file that lives outside the workspace (no symlink follow)."""
    raw = Path(key_path).expanduser()
    if not raw.is_absolute():
        raise PermissionError("WIRING_AUTHORITY_KEY_PATH_NOT_ABSOLUTE")
    if os.path.lexists(raw) and stat.S_ISLNK(os.lstat(raw).st_mode):
        raise PermissionError("WIRING_AUTHORITY_KEY_FILE_UNSAFE: must be a regular 0600 file owned by this user")
    ws_st, real_raw = os.stat(ws), Path(os.path.realpath(raw))  # compare (st_dev, st_ino): string prefixes miss case/firmlink aliases
    if any(os.path.exists(anc) and os.path.samestat(ws_st, os.stat(anc)) for anc in (real_raw, *real_raw.parents)):
        raise PermissionError("WIRING_AUTHORITY_KEY_INSIDE_WORKSPACE")
    fd = os.open(raw, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        # win32 has no POSIX owner/mode bits (`os.getuid` is absent): require a regular, non-symlink file there.
        posix_unsafe = sys.platform != "win32" and bool(st.st_mode & 0o077 or st.st_uid != os.getuid())
        if not stat.S_ISREG(st.st_mode) or posix_unsafe or raw.is_symlink():
            raise PermissionError("WIRING_AUTHORITY_KEY_FILE_UNSAFE: must be a regular 0600 file owned by this user")
        pem = fh.read(16384)
    if b"PRIVATE KEY-----" not in pem:
        raise PermissionError("WIRING_AUTHORITY_KEY_NOT_PEM")
    return pem


def cli_signer_for(ws: Path, key_path: str | None) -> Callable[[bytes], str] | None:
    """`--authority-key <pem>` signs with that file; otherwise an enrolled workspace uses its configured store."""
    from bootstrap.authority_signer import lazy_cli_signer, sign_with_pem

    if key_path:
        pem = read_authority_key_pem(Path(key_path), ws)
        return lambda message: sign_with_pem(ws, pem, message)
    pub_path = authority_pub_path(ws)
    if not os.path.lexists(pub_path):
        return None
    from engine.p256_verify import normalize_authority_pub
    return lazy_cli_signer(ws, normalize_authority_pub(json.loads(pub_path.read_text(encoding="utf-8"))))


def _fail(code: str) -> int:
    sys.stderr.write(json.dumps({"error": code}) + "\n")
    return 2


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--verify-only"]:
        res = verify_staged_bundle()
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res["valid"] else 1
    key_path: str | None = None
    if args[:1] == ["--authority-key"]:
        if len(args) < 2:
            return _fail("WIRING_AUTHORITY_KEY_PATH_REQUIRED")
        key_path, args = args[1], args[2:]
    if args:
        return _fail(f"WIRING_UNKNOWN_ARGUMENTS:{args}")  # usage: [--verify-only | --authority-key <absolute pem path>]
    try:  # a wrong or unreadable key stops here, before the prompt (the Keychain store may ask the user once)
        signer = cli_signer_for(ROOT, key_path)
        if signer is not None and os.path.lexists(authority_pub_path(ROOT)):
            preflight_authority_signer(ROOT, signer)
    except (OSError, ValueError) as exc:
        return _fail(str(exc))
    check = verify_staged_bundle()
    print(json.dumps(check, indent=2, sort_keys=True))
    if not check["valid"]:
        return _fail("WIRING_APPLY_REFUSED: the staged bundle failed verification; nothing was written")
    if not sys.stdin.isatty():
        return _fail("WIRING_APPLY_REQUIRES_OWNER_TTY: run the apply from an interactive owner console")
    from scripts.apply_win32_protected_locks import deferred_signals, read_owner_confirmation
    token = confirmation_token(check)
    try:
        typed = read_owner_confirmation(f"Review the targets above, then type {token} at the physical console to apply and seal: ")
    except OSError as exc:
        return _fail(f"WIRING_APPLY_REQUIRES_OWNER_TTY:{type(exc).__name__}")
    if typed != token:
        return _fail("WIRING_APPLY_CONFIRMATION_MISMATCH: nothing was written")
    with deferred_signals():  # SIGINT/SIGTERM/SIGHUP/SIGQUIT during the writes and the seal are delivered after the outcome prints
        try:
            result = apply_protected_wiring(ROOT, authority_signer=signer, confirmed_token=token)
        except (OSError, ValueError, RuntimeError) as exc:
            return _fail(str(exc))
        print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
