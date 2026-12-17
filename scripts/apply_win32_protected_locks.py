#!/usr/bin/env python3
"""
Owner-TTY applicator for the staged `win32` protected-path patches (`scripts/apply_win32_protected_locks.py`, `W3-GAP-02`).

AST-lints (`verify_staged_source`: a check on owner-reviewed checkout files, not a sandbox) and loads the staged transforms in
`patches/staged/` for `engine/policy_gate.py`, `engine/integrity_ledger.py`, `engine/stepup_review.py` and `nomos` (`TARGETS`).

`--dry-run` / `--verify` are read-only and print `{target: {already_applied, post_loc, sha256_before, sha256_after, ast_valid}}`
(under `targets`, beside `authority_key`, with `--verify-authority-key`). `--dry-run` exits 0 when every target can be patched,
`--verify` exits 0 only when every target is already patched (1 otherwise); both exit 2 on an error. `--apply` always runs the
authority-key preflight (`verify_authority_key`), then needs a TTY and the printed token typed at the console device (`CONIN$` on
win32, `/dev/tty` elsewhere). It replaces each changed file atomically with its current mode (the `TARGETS` mode if none is set,
or always with `--enforce-canonical-modes`) and restores every replaced file if a later write fails. `DEFERRED_SIGNALS` are held
until the outcome is printed (SIGKILL and power loss cannot be). The WORM anchor is NOT resealed here (`SEAL_HINT`).
"""

from __future__ import annotations

import argparse, ast, contextlib, hashlib, hmac, importlib.util, json, os, signal, stat, subprocess, sys, tempfile, threading  # noqa: E401
from pathlib import Path
from types import ModuleType
from typing import Any, Callable, Iterator, Mapping

inferred_anger_or_yelling: bool = False

REPO_ROOT = Path(__file__).resolve().parents[1]
STAGED_DIR = REPO_ROOT / "patches" / "staged"
MAX_ENGINE_LOC = 380
STAGED_MODULES: dict[str, str] = {"policy_gate": "policy_gate_v23_win32_lock.py", "integrity_ledger": "integrity_ledger_v23_win32_lock.py",
                                  "stepup_tty": "stepup_review_v23_win32_tty.py"}
TARGETS: tuple[tuple[str, str, str, int], ...] = (  # modes: the canonical owner checkout's permissions
    ("engine/policy_gate.py", "policy_gate", "render_win32_safe_policy_gate", 0o600),
    ("engine/integrity_ledger.py", "integrity_ledger", "render_win32_safe_integrity_ledger", 0o600),
    ("engine/stepup_review.py", "stepup_tty", "transform_stepup_review_win32_tty", 0o644),
    ("nomos", "stepup_tty", "transform_nomos_win32_tty", 0o700),
)
_ALLOWED_IMPORTS = frozenset({"__future__", "ast", "re"})
_FORBIDDEN_NAMES = frozenset({"eval", "exec", "compile", "open", "getattr", "setattr", "delattr", "globals", "locals", "vars", "input", "breakpoint"})
_ALLOWED_DUNDERS = frozenset({"__all__"})
ENV_KEY_PATH = "NOMOS42_AUTHORITY_PRIVKEY_PATH"
DEFAULT_KEY_PARTS = (".nomos42", "keys", "iso42001_authority.pem")  # under $HOME; used only when ENV_KEY_PATH is unset
AUTHORITY_PUB_REL = ".nomos42_data/anchors/fim_authority_pub.json"
MAX_PIN_BYTES = 4096
SEAL_EVENT = "WIN32_PROTECTED_LOCKS_V23"
DEFERRED_SIGNALS = tuple(getattr(signal, n) for n in ("SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT", "SIGBREAK") if hasattr(signal, n))
SEAL_HINT = (f'At the owner TTY: export {ENV_KEY_PATH}="$HOME/.nomos42/keys/iso42001_authority.pem", then run '
             f"`/opt/homebrew/bin/python3 -I ./nomos status --seal {SEAL_EVENT}`, review the printed step-up ticket for >= 1.5s "
             "(the physical TTY review dwell), and type exact lowercase `reseal-ledger` to reseal the WORM anchor over the patched files.")


def _tty_input_device() -> str:
    return "CONIN$" if sys.platform == "win32" else "/dev/tty"


def _read_regular(path: Path) -> str:
    if not os.path.lexists(path):
        raise FileNotFoundError(f"TARGET_MISSING:{path.name}")
    if os.path.realpath(path) != os.path.abspath(path):  # a symlinked ancestor would redirect the write outside the workspace
        raise PermissionError(f"TARGET_UNDER_SYMLINKED_DIRECTORY:{path.name}")
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise PermissionError(f"TARGET_NOT_SINGLE_LINK_REGULAR_FILE:{path.name}")
    return path.read_bytes().decode("utf-8")  # bytes, not read_text: CRLF stays CRLF in the hashes and on rollback


def verify_staged_source(src: str, name: str) -> None:
    """Imports only `__future__`/`ast`/`re`; no dynamic-evaluation, reflection or I/O builtin name; no dunder but `__all__`."""
    tree = ast.parse(src, filename=name)
    for node in ast.walk(tree):
        label = node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else ""
        if isinstance(node, ast.Import):
            bad = [a.name for a in node.names if a.name.split(".")[0] not in _ALLOWED_IMPORTS]
        elif isinstance(node, ast.ImportFrom):
            bad = [] if (node.module or "").split(".")[0] in _ALLOWED_IMPORTS else [node.module or "."]
        elif (isinstance(node, ast.Name) and label in _FORBIDDEN_NAMES) or (label.startswith("__") and label not in _ALLOWED_DUNDERS):
            bad = [label]
        else:
            bad = []
        if bad:
            raise PermissionError(f"STAGED_TRANSFORM_IMPURE:{name}:{bad[0]}")


def load_staged_transforms(staged_dir: Path = STAGED_DIR) -> dict[str, Callable[[str], str]]:
    """AST-verify, then load, every staged transform; return `{target_rel: transform}`."""
    modules: dict[str, ModuleType] = {}
    for key, fname in STAGED_MODULES.items():
        path = staged_dir / fname
        verify_staged_source(_read_regular(path), fname)
        spec = importlib.util.spec_from_file_location(f"_win32_staged_{key}", path)
        if spec is None or spec.loader is None:
            raise ImportError(f"STAGED_TRANSFORM_UNLOADABLE:{fname}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        modules[key] = mod
    out: dict[str, Callable[[str], str]] = {}
    for rel, key, func, _mode in TARGETS:
        fn = getattr(modules[key], func, None)
        if not callable(fn):
            raise ImportError(f"STAGED_TRANSFORM_MISSING:{func}")
        out[rel] = fn
    return out


def evaluate(workspace_root: Path, transforms: dict[str, Callable[[str], str]]) -> tuple[dict[str, Any], dict[str, str]]:
    """Read-only: `(report, {rel: patched_source})`. A target that cannot be transformed reports `error`."""
    report, patched = {}, {}
    for rel, _key, _func, _mode in TARGETS:
        try:
            before = _read_regular(workspace_root / rel)
            has_crlf = "\r\n" in before
            norm_after = transforms[rel](before.replace("\r\n", "\n") if has_crlf else before)
            ast.parse(norm_after)  # valid output first, then idempotency, then the line ceiling
            if transforms[rel](norm_after) != norm_after:
                raise ValueError("TRANSFORM_NOT_IDEMPOTENT")
            after = norm_after.replace("\n", "\r\n") if has_crlf else norm_after
            post_loc = len(after.splitlines())
            if rel.startswith("engine/") and post_loc > MAX_ENGINE_LOC:
                raise ValueError(f"ENGINE_LOC_EXCEEDS_{MAX_ENGINE_LOC}:{post_loc}")
        except (OSError, ValueError, SyntaxError) as exc:  # PermissionError is an OSError
            report[rel] = {"error": f"{type(exc).__name__}:{str(exc)[:160]}", "ast_valid": False}
            continue
        digests = {f"sha256_{k}": hashlib.sha256(v.encode("utf-8")).hexdigest() for k, v in (("before", before), ("after", after))}
        report[rel] = {"already_applied": before == after, "post_loc": post_loc, **digests, "ast_valid": True}
        patched[rel] = after
    return report, patched


def confirmation_token(report: dict[str, Any]) -> str:
    """Binds the owner's typed confirmation to the exact post-patch contents."""
    joined = "|".join(f"{rel}:{report[rel]['sha256_after']}" for rel, *_ in TARGETS)
    return "APPLY-WIN32-" + hashlib.sha256(joined.encode("utf-8")).hexdigest()[:8].upper()


def read_owner_confirmation(prompt: str) -> str:
    """Read one line from the physical console device; stdin is never trusted for this."""
    with open(_tty_input_device(), "r", encoding="utf-8") as tty_in:
        sys.stdout.write(prompt)
        sys.stdout.flush()
        return tty_in.readline().strip()


def _atomic_write(path: Path, text: str, mode: int) -> None:
    tmp = path.with_name(f".{path.name}.win32-apply.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:  # bytes on a binary fd: the written file is exactly what `sha256_after` hashed
            fh.write(text.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.lexists(tmp):
            os.unlink(tmp)
        raise


@contextlib.contextmanager
def deferred_signals() -> Iterator[list[int]]:
    """Hold `DEFERRED_SIGNALS` until the block exits, then restore the prior handlers and re-raise each one received once, in
    order (a raising handler does not drop the rest). A nested block hands its signals to the outer one; off the main thread it runs undeferred."""
    pending: list[int] = []
    if threading.current_thread() is not threading.main_thread():
        yield pending
        return
    prior = {s: signal.getsignal(s) for s in DEFERRED_SIGNALS}
    try:
        for s in DEFERRED_SIGNALS:  # inside the try: a failed install still restores every prior handler
            signal.signal(s, lambda num, _frame: pending.append(num))
        yield pending
    finally:
        for s, handler in prior.items():
            signal.signal(s, signal.SIG_DFL if handler is None else handler)
        first: BaseException | None = None
        for num in dict.fromkeys(pending):
            try:
                signal.raise_signal(num)
            except BaseException as exc:  # e.g. KeyboardInterrupt from SIGINT; later signals must still be delivered
                first = first or exc
        if first is not None:
            raise first


def apply_patches(workspace_root: Path, report: dict[str, Any], patched: dict[str, str], enforce_modes: bool = False) -> list[str]:
    """Replace every not-yet-applied target, or restore each one already replaced (prior text and mode) if a later one fails;
    `WIN32_ROLLBACK_INCOMPLETE:<rels>` names any a restore missed. `DEFERRED_SIGNALS` wait for the whole block."""
    if any("error" in row for row in report.values()):
        raise PermissionError("WIN32_APPLY_REFUSED_TARGET_ERRORS")
    written: list[tuple[str, str, int]] = []
    with deferred_signals():
        try:
            for rel, _key, _func, mode in TARGETS:
                if report[rel]["already_applied"]:
                    continue
                path = workspace_root / rel
                before = _read_regular(path)
                if hashlib.sha256(before.encode("utf-8")).hexdigest() != report[rel]["sha256_before"]:
                    raise PermissionError(f"WIN32_APPLY_TARGET_CHANGED_DURING_REVIEW:{rel}")
                prior_mode = stat.S_IMODE(os.lstat(path).st_mode)
                _atomic_write(path, patched[rel], mode if enforce_modes else (prior_mode or mode))
                written.append((rel, before, prior_mode or mode))
        except BaseException as exc:
            stuck = []
            for rel, before, prior_mode in reversed(written):
                try:
                    _atomic_write(workspace_root / rel, before, prior_mode)
                except OSError:
                    stuck.append(rel)
            if stuck:
                raise OSError(f"WIN32_ROLLBACK_INCOMPLETE:{','.join(stuck)}") from exc
            raise
    return [rel for rel, _before, _mode in written]


def resolve_authority_key_path(env: Mapping[str, str]) -> Path | None:
    """`ENV_KEY_PATH` when set, else `$HOME/.nomos42/keys/iso42001_authority.pem` if that path exists, else None."""
    if raw := env.get(ENV_KEY_PATH, "").strip():
        return Path(raw).expanduser()
    home = env.get("HOME", "")
    return Path(home, *DEFAULT_KEY_PARTS) if home and os.path.lexists(Path(home, *DEFAULT_KEY_PARTS)) else None


def verify_authority_key(workspace_root: Path, env: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Seal-step preflight: an enrolled pin must pass the engine's own check, and the key must be a single-link regular file (0600,
    this user's, on POSIX) outside the workspace, an unencrypted PEM whose P-256 point equals the pin. Checks run on the open fd."""
    pub_path = workspace_root / AUTHORITY_PUB_REL
    try:
        os.lstat(pub_path)
    except FileNotFoundError:  # only a missing pin means "no pin"; EACCES and the like propagate and refuse
        return {"status": "NO_AUTHORITY_PIN", "key_id": None}
    sys.path[:0] = [] if str(REPO_ROOT) in sys.path else [str(REPO_ROOT)]
    from bootstrap.authority_signer import public_point_from_pem
    from engine.p256_verify import normalize_authority_pub
    try:  # over MAX_PIN_BYTES, or anything the engine's own loader would refuse, is malformed
        pub = normalize_authority_pub(json.loads(raw if len(raw := _read_regular(pub_path)) <= MAX_PIN_BYTES else "null"))
    except (ValueError, RecursionError) as exc:
        raise PermissionError("AUTHORITY_PUB_PIN_MALFORMED") from exc
    if pub["store"] == "keychain":  # the seal signs from the login Keychain: there is no key file to check
        return {"status": "AUTHORITY_KEY_IN_KEYCHAIN_NOT_CHECKED", "key_id": pub["key_id"]}
    env = os.environ if env is None else env
    key = resolve_authority_key_path(env)
    if key is None or not key.is_absolute():
        raise PermissionError(f"AUTHORITY_KEY_PATH_UNSET: export {ENV_KEY_PATH} as an absolute path outside the workspace")
    if stat.S_ISLNK(os.lstat(key).st_mode):
        raise PermissionError("AUTHORITY_KEY_NOT_SINGLE_LINK_REGULAR_FILE")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)  # a FIFO cannot block
    with os.fdopen(os.open(key, flags), "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise PermissionError("AUTHORITY_KEY_NOT_SINGLE_LINK_REGULAR_FILE")
        if sys.platform != "win32" and (stat.S_IMODE(st.st_mode) != 0o600 or st.st_uid != os.getuid()):
            raise PermissionError(f"AUTHORITY_KEY_MODE_NOT_0600:{stat.S_IMODE(st.st_mode):o}")
        ws_st, real = os.stat(workspace_root), Path(os.path.realpath(key))  # inode walk: a string prefix misses case aliases
        if any(os.path.exists(p) and os.path.samestat(ws_st, os.stat(p)) for p in (real, *real.parents)):
            raise PermissionError("AUTHORITY_KEY_INSIDE_WORKSPACE")
        pem = fh.read(16384)
    if b"PRIVATE KEY-----" not in pem or b"ENCRYPTED" in pem:
        raise PermissionError("AUTHORITY_KEY_NOT_UNENCRYPTED_PEM")
    with tempfile.TemporaryDirectory(prefix="win32-authority-preflight-") as scratch:  # openssl's TMPDIR lives here, not in the workspace
        qx, qy = public_point_from_pem(Path(scratch), pem)
    if not (hmac.compare_digest(qx, pub["qx"]) and hmac.compare_digest(qy, pub["qy"])):
        raise PermissionError("AUTHORITY_KEY_DOES_NOT_MATCH_PINNED_PUB")
    out = {"status": "AUTHORITY_KEY_MATCHES_PIN", "key_id": pub["key_id"], "key_path_source": "env" if env.get(ENV_KEY_PATH, "").strip() else "default"}
    return out if out["key_path_source"] == "env" else {**out, "seal_step_requires_export": ENV_KEY_PATH}  # the seal reads only the env var


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Evaluate or apply the staged win32 protected-path patches.")
    parser.add_argument("--workspace-root", default=str(REPO_ROOT))
    mode = parser.add_mutually_exclusive_group(required=True)
    for flag in ("--dry-run", "--verify", "--apply"):
        mode.add_argument(flag, action="store_true")
    parser.add_argument("--verify-authority-key", action="store_true", help="check the seal step's authority key (always on with --apply)")
    parser.add_argument("--enforce-canonical-modes", action="store_true", help="write each replaced file with its TARGETS mode")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = _parse_args(argv)
    ws = Path(os.path.realpath(args.workspace_root))
    try:
        transforms = load_staged_transforms()
        authority = verify_authority_key(ws) if args.verify_authority_key or args.apply else {"status": "NOT_CHECKED"}
    except (OSError, ImportError, SyntaxError, ValueError, RecursionError, subprocess.SubprocessError) as exc:  # JSONDecodeError is a ValueError
        print(json.dumps({"error": f"{type(exc).__name__}:{str(exc)[:160]}"}, indent=2, sort_keys=True))
        return 2
    report, patched = evaluate(ws, transforms)
    failed = any("error" in row for row in report.values())
    if not args.apply:
        print(json.dumps({"targets": report, "authority_key": authority} if args.verify_authority_key else report, indent=2, sort_keys=True))
        return 2 if failed else 0 if args.dry_run or all(row["already_applied"] for row in report.values()) else 1
    if failed:
        print(json.dumps({"status": "WIN32_APPLY_REFUSED", "targets": report}, indent=2, sort_keys=True))
        return 2
    if not sys.stdin.isatty():
        sys.stderr.write("WIN32_APPLY_REQUIRES_OWNER_TTY: run --apply from an interactive owner console.\n")
        return 2
    token = confirmation_token(report)
    print(json.dumps(report, indent=2, sort_keys=True))
    try:
        typed = read_owner_confirmation(f"Review the targets above, then type {token} at the physical console to apply: ")
    except OSError as exc:
        sys.stderr.write(f"WIN32_APPLY_REQUIRES_OWNER_TTY: {type(exc).__name__}\n")
        return 2
    if typed != token:
        sys.stderr.write("WIN32_APPLY_CONFIRMATION_MISMATCH: nothing was written.\n")
        return 2
    with deferred_signals():  # a signal during the apply is re-raised only after its outcome is printed
        try:
            written = apply_patches(ws, report, patched, enforce_modes=args.enforce_canonical_modes)
        except OSError as exc:
            sys.stderr.write(f"WIN32_APPLY_FAILED: {type(exc).__name__}:{str(exc)[:160]}\n")
            return 2
        print(json.dumps({"status": "WIN32_PATCHES_APPLIED", "written": written, "authority_key": authority, "next_step": SEAL_HINT}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
