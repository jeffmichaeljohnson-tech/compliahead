#!/usr/bin/env python3
"""
Transactional content-diff-only stage promoter (`FD-03a/b`). A path in both `--stage-dir` and `--workspace-root` with equal SHA-256
is skipped whatever its mode; `added` = only in stage, `modified` = different digests, `untracked_in_stage` = only in the workspace
(reported, never deleted). `classify` lists every exit-2 refusal (links, protected paths, name collisions, unreadable directories)
and, as `skipped_stage_dirs`, every non-cache stage directory the walk leaves out, so content left behind is visible in review.
`--dry-run` only reads. `--verify-lease` reads the active write lease only if `.nomos42_data/anchors/active_write_lease.json` exists.
`--apply` checks the lease, reads the reviewed dry-run's `PROMOTE-STAGE-<8HEX>` phrase from `/dev/tty` (`CONIN$` on win32), then holds
`DEFERRED_SIGNALS` until the outcome is printed while each file goes through a same-directory temp file, `fsync` and `os.replace`;
any failure restores modified files and removes added files and created directories. `--verify`: exit 0 iff every stage file matches.
"""

from __future__ import annotations

import argparse, contextlib, hashlib, hmac, itertools, json, os, stat, sys, tempfile  # noqa: E401
from pathlib import Path
from typing import Any, Callable

sys.dont_write_bytecode = True  # --dry-run writes nothing, not even __pycache__
REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [] if str(REPO_ROOT) in sys.path else [str(REPO_ROOT)]

from engine.integrity_ledger import IMMUTABLE_PROTECTED_PREFIXES  # noqa: E402
from engine.ledger_verify import is_immutable_protected_path  # noqa: E402
from scripts.apply_win32_protected_locks import DEFERRED_SIGNALS, deferred_signals  # noqa: E402,F401

inferred_anger_or_yelling: bool = False

SKIP_DIRS = frozenset({".git", ".nomos42_data", ".compliahead_data", "__pycache__", ".pytest_cache", "target", ".claude", ".DS_Store"})
SKIP_FILES = frozenset({".DS_Store", ".git"})  # a `.git` file is a worktree pointer; other skip names as files are promoted or refused
SKIP_SUFFIXES = (".pyc", ".pyo")
PROTECTED_PREFIXES: tuple[str, ...] = (*IMMUTABLE_PROTECTED_PREFIXES, ".nomos42_data/")
LEASE_REL = Path(".nomos42_data") / "anchors" / "active_write_lease.json"
TAURI_TARGET_REL = Path("apps") / "desktop_shell" / "src-tauri" / "target"
TEST_MODE_ENV = "COMPLIAHEAD_STAGE_PROMOTE_TEST_MODE"


def _sha256(path: Path) -> str:
    with open(path, "rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def _single_link_regular(st: os.stat_result) -> bool:
    return stat.S_ISREG(st.st_mode) and st.st_nlink == 1


def _reraise(exc: OSError) -> None:
    raise exc  # os.walk would otherwise skip an unreadable directory without a word


def walk_tree(root: Path, skipped: list[str] | None = None) -> dict[str, os.stat_result]:
    """`{rel_posix: lstat}` of every non-directory entry (links not followed, `SKIP_*` left out); skipped non-cache dirs go to `skipped`."""
    out: dict[str, os.stat_result] = {}
    for dirpath, dirnames, filenames in os.walk(root, onerror=_reraise, followlinks=False):
        base, names = Path(dirpath), [n for n in dirnames if n not in SKIP_DIRS]
        if skipped is not None:
            skipped += [(base / n).relative_to(root).as_posix() for n in dirnames if n in SKIP_DIRS - {"__pycache__", ".pytest_cache"}]
        dirnames[:] = [n for n in names if not os.path.islink(base / n)]  # a symlinked directory is recorded, never entered
        for name in [*(n for n in names if n not in dirnames), *(f for f in filenames if f not in SKIP_FILES and not f.endswith(SKIP_SUFFIXES))]:
            out[(base / name).relative_to(root).as_posix()] = os.lstat(base / name)
    return out


def _target_problem(workspace_root: Path, rel: str, added: bool) -> str | None:
    """Each existing component must be spelled exactly as staged and each ancestor be a real directory; an added target must not exist."""
    cur, parts = workspace_root, Path(rel).parts
    for i, part in enumerate(parts):
        if not os.path.lexists(cur / part):
            return None
        if part not in os.listdir(cur):  # a case-insensitive or normalising volume resolved a differently spelled entry
            return f"WORKSPACE_TARGET_NAME_COLLISION:{rel}"
        cur = cur / part
        if i < len(parts) - 1 and (stat.S_ISLNK(os.lstat(cur).st_mode) or not stat.S_ISDIR(os.lstat(cur).st_mode)):
            return f"WORKSPACE_TARGET_UNDER_SYMLINK_OR_NON_DIRECTORY:{rel}"
    return f"ADDED_TARGET_ALREADY_EXISTS:{rel}" if added else None


def target_mode(stage_mode: int, canon_mode: int | None) -> int:
    """Added: 0o755 if the stage file has an execute bit, else 0o644. Modified: keep the canonical mode; a stage file that newly
    gained an execute bit gets owner execute, or 0o755 when group/world can read it."""
    if canon_mode is None:
        return 0o755 if stage_mode & 0o111 else 0o644
    if stage_mode & 0o111 and not canon_mode & 0o111:
        return 0o755 if canon_mode & 0o044 else canon_mode | 0o100
    return canon_mode


def classify(stage_dir: Path, workspace_root: Path, fail_on_missing: bool = False) -> dict[str, Any]:
    """Read-only content diff of the two trees; `problems` non-empty means refuse (exit 2)."""
    skipped: list[str] = []
    stage, canon = walk_tree(stage_dir, skipped), walk_tree(workspace_root)
    problems: list[str] = []
    mode_only: list[str] = []
    unchanged = 0
    rows: dict[str, list[dict[str, Any]]] = {"added": [], "modified": []}
    for rel in sorted(stage):
        s_st, c_st = stage[rel], canon.get(rel)
        if not _single_link_regular(s_st) or (c_st is not None and not _single_link_regular(c_st)):
            problems.append(f"{'STAGE' if not _single_link_regular(s_st) else 'WORKSPACE_TARGET'}_SYMLINK_HARDLINK_OR_NON_REGULAR:{rel}")
            continue
        s_mode, s_sha = stat.S_IMODE(s_st.st_mode), _sha256(stage_dir / rel)
        c_mode, c_sha = (None, None) if c_st is None else (stat.S_IMODE(c_st.st_mode), _sha256(workspace_root / rel))
        if c_sha == s_sha:  # content-identical: never promoted, whatever the modes say
            unchanged, mode_only = unchanged + 1, mode_only + ([rel] if s_mode != c_mode else [])
            continue
        kind = "added" if c_st is None else "modified"
        rows[kind].append({"path": rel, "kind": kind, "stage_sha256": s_sha, "canon_sha256": c_sha, "stage_mode": oct(s_mode),
                           "canon_mode": None if c_mode is None else oct(c_mode), "target_mode": oct(target_mode(s_mode, c_mode))})
        if is_immutable_protected_path(rel, PROTECTED_PREFIXES):
            problems.append(f"PROTECTED_PATH_REFUSED:{rel}")
        if (found := _target_problem(workspace_root, rel, kind == "added")) is not None:
            problems.append(found)
    untracked = sorted(rel for rel in canon if rel not in stage)
    if fail_on_missing and untracked:
        problems.append(f"MISSING_IN_STAGE:{len(untracked)}")
    both = rows["added"] + rows["modified"]
    digest = hashlib.sha256(json.dumps(both, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    return {"ok": not problems, "problems": problems, "added_count": len(rows["added"]), "modified_count": len(rows["modified"]),
            "unchanged_count": unchanged, "skipped_stage_dirs": sorted(skipped),
            "mode_only_unchanged_skipped_count": len(mode_only), "mode_only_unchanged_skipped": mode_only, **rows,
            "untracked_in_stage_count": len(untracked), "untracked_in_stage": untracked, "manifest_digest": digest,
            "confirm_phrase": "PROMOTE-STAGE-" + digest[:8].upper(),
            "recommended_lease_globs": sorted("".join(f"[{c}]" if c in "*?[" else c for c in r["path"]) for r in both),
            "empty_tauri_target_dirs_count": len(empty_tauri_target_dirs(workspace_root))}


def empty_tauri_target_dirs(workspace_root: Path) -> list[Path]:
    """Directories under `TAURI_TARGET_REL` (not the root itself) that hold only empty directories, deepest first."""
    root = workspace_root / TAURI_TARGET_REL
    if _target_problem(workspace_root, (TAURI_TARGET_REL / "x").as_posix(), False) or not os.path.lexists(root) or not stat.S_ISDIR(os.lstat(root).st_mode):
        return []
    found: list[Path] = []

    def visit(d: Path) -> bool:
        empty = True
        for entry in sorted(os.scandir(d), key=lambda e: e.name):  # a file or a symlink (to anything) keeps its directory
            empty = (visit(Path(entry.path)) if entry.is_dir(follow_symlinks=False) else False) and empty
        if empty and d != root:
            found.append(d)
        return empty

    visit(root)
    return found


def prune_empty_tauri_target(workspace_root: Path) -> tuple[list[str], list[str]]:
    """(removed, errors): runs after the files are written, so a failure here is reported, never raised."""
    removed: list[str] = []
    try:
        for d in empty_tauri_target_dirs(workspace_root):
            if not os.path.islink(d):
                os.rmdir(d)  # rmdir refuses a non-empty directory
                removed.append(d.relative_to(workspace_root).as_posix())
    except OSError as exc:
        return removed, [f"{type(exc).__name__}:{exc}"]
    return removed, []


def verify_lease(workspace_root: Path, rels: list[str]) -> dict[str, Any]:
    """`unleased_paths` under the active write lease; never constructs the ledger (which creates `.nomos42_data`) without one."""
    lease = workspace_root / LEASE_REL
    if os.path.realpath(lease) != str(lease) or not lease.is_file():  # missing, or reached through a symlink
        return {"ok": False, "reason": "ACTIVE_WRITE_LEASE_MISSING", "unleased_paths": sorted(rels)}
    from engine.integrity_ledger import PersistentWormLedgerFIM
    ledger = PersistentWormLedgerFIM(workspace_root)
    state, globs = ledger.get_active_lease_state()
    unleased = sorted(r for r in rels if not ledger._is_lease_permitted(r, globs))  # protected paths are never leased
    return {"ok": not unleased, "reason": None if not unleased else "PATHS_NOT_LEASED" if state == "LEASE_VALID" else state,
            "lease_state": state, "active_lease_globs": globs, "unleased_paths": unleased}


def read_confirmation(plan: dict[str, Any], test_phrase: str | None) -> str:
    """The phrase is not printed here, so a changed plan cannot pass. Separate read/write handles: "r+" on a tty is not seekable."""
    if test_phrase is not None:
        if os.environ.get(TEST_MODE_ENV) != "1":
            raise PermissionError(f"CONFIRM_PHRASE_FLAG_REQUIRES_{TEST_MODE_ENV}")
        return test_phrase
    with open("CONIN$" if sys.platform == "win32" else "/dev/tty", "r", encoding="utf-8") as tty, open("CONOUT$" if sys.platform == "win32" else "/dev/tty", "w", encoding="utf-8") as out:
        out.write(f"Promote {plan['added_count']} added and {plan['modified_count']} modified files (manifest {plan['manifest_digest'][:16]}).\n"
                  "Type the confirm_phrase from your --dry-run review: ")
        out.flush()
        return tty.readline().strip()


def _atomic_write(path: Path, data: bytes, mode: int) -> None:
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".promote.tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            if hasattr(os, "fchmod"): os.fchmod(fh.fileno(), mode)
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        if sys.platform != "win32":  # make the rename itself durable
            dfd = os.open(path.parent, os.O_RDONLY)
            os.fsync(dfd)
            os.close(dfd)
    except BaseException:
        if os.path.lexists(tmp):
            os.unlink(tmp)
        raise


def _read_checked(path: Path, want_sha: str, label: str) -> bytes:
    if not _single_link_regular(os.lstat(path)):
        raise PermissionError(f"{label}_NOT_SINGLE_LINK_REGULAR_FILE:{path.name}")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != want_sha:
        raise PermissionError(f"{label}_CHANGED_DURING_REVIEW:{path.name}")
    return data


def _make_parents(workspace_root: Path, parent: Path, created_dirs: list[Path]) -> None:
    missing = list(itertools.takewhile(lambda d: d != workspace_root and not os.path.lexists(d), [parent, *parent.parents]))
    for d in reversed(missing):
        os.mkdir(d, 0o755)
        created_dirs.append(d)
        if not hasattr(os, "geteuid") or os.lstat(d).st_uid == os.geteuid():
            os.chmod(d, 0o755)  # the 0o077 umask set in main() would otherwise leave 0o700


def apply_plan(stage_dir: Path, workspace_root: Path, plan: dict[str, Any]) -> list[str]:
    """Write every `added`/`modified` row; on any failure restore the pre-apply bytes and modes, remove added files and created
    directories, then re-raise (`STAGE_ROLLBACK_INCOMPLETE:<rels>` names any a restore missed). `DEFERRED_SIGNALS` wait."""
    snapshots: list[tuple[Path, bytes, int]] = []
    created: list[Path] = []
    created_dirs: list[Path] = []
    written: list[str] = []
    with deferred_signals():
        try:
            for row in plan["modified"] + plan["added"]:
                rel, dst = row["path"], workspace_root / row["path"]
                if (found := _target_problem(workspace_root, rel, row["kind"] == "added")) is not None:  # re-checked at write time
                    raise PermissionError(found)
                data = _read_checked(stage_dir / rel, row["stage_sha256"], "STAGE_FILE")
                if row["kind"] == "modified":
                    snapshots.append((dst, _read_checked(dst, row["canon_sha256"], "CANONICAL_FILE"), stat.S_IMODE(os.lstat(dst).st_mode)))
                else:
                    _make_parents(workspace_root, dst.parent, created_dirs)
                    created.append(dst)
                _atomic_write(dst, data, int(row["target_mode"], 8))
                written.append(rel)
        except BaseException as exc:
            missed: list[str] = []
            undo: list[tuple[Path, Callable[[], object]]] = [(p, lambda p=p, b=b, m=m: _atomic_write(p, b, m)) for p, b, m in reversed(snapshots)]
            undo += [(p, lambda p=p: os.path.lexists(p) and os.unlink(p)) for p in reversed(created)]
            undo += [(d, lambda d=d: os.rmdir(d)) for d in reversed(created_dirs)]
            for path, step in undo:
                try:
                    step()
                except OSError:
                    missed.append(path.relative_to(workspace_root).as_posix())
            if missed:
                raise RuntimeError(f"STAGE_ROLLBACK_INCOMPLETE:{','.join(missed)}") from exc
            raise
    return written


def _resolve_root(raw: str, label: str) -> Path:
    path = Path(os.path.realpath(raw))  # resolves an ancestor link such as macOS /tmp -> /private/tmp
    if os.path.islink(raw.rstrip("/\\") or raw) or not path.is_dir():
        raise PermissionError(f"{label}_IS_SYMLINK_OR_NOT_A_DIRECTORY")
    return path


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Content-diff-only stage promoter (dry-run, verify-lease, apply, verify).")
    parser.add_argument("--stage-dir", required=True)
    parser.add_argument("--workspace-root", required=True, help="the canonical checkout; no default, so a run from the stage cannot target itself")
    mode = parser.add_mutually_exclusive_group(required=True)
    for flag in ("--dry-run", "--verify-lease", "--apply", "--verify"):
        mode.add_argument(flag, action="store_true")
    parser.add_argument("--prune-empty-tauri-target", action="store_true", help="with --apply: remove empty dirs under src-tauri/target")
    parser.add_argument("--fail-on-missing-in-stage", action="store_true")
    parser.add_argument("--confirm-phrase", default=None, help=f"non-TTY unit tests only; requires {TEST_MODE_ENV}=1")
    return parser.parse_args(argv)


def _run(args: argparse.Namespace, held: contextlib.ExitStack) -> tuple[int, dict[str, Any]]:
    stage, ws = _resolve_root(args.stage_dir, "STAGE_DIR"), _resolve_root(args.workspace_root, "WORKSPACE_ROOT")
    if stage == ws or ws in stage.parents or stage in ws.parents:
        raise ValueError("STAGE_AND_WORKSPACE_OVERLAP")
    plan = classify(stage, ws, args.fail_on_missing_in_stage)
    rels = [r["path"] for r in plan["added"] + plan["modified"]]
    if args.dry_run or not plan["ok"]:
        return (0 if plan["ok"] else 2), {"mode": "dry-run" if args.dry_run else "refused", **plan}
    if args.verify:
        return (0 if not rels else 1), {"mode": "verify", "ok": not rels, "matched_count": plan["unchanged_count"], "mismatched_paths": sorted(rels)}
    lease = verify_lease(ws, rels) if rels or args.verify_lease else {"ok": True, "unleased_paths": []}
    if args.verify_lease or not lease["ok"]:
        return (0 if lease["ok"] else 2), {"mode": "verify-lease", "manifest_digest": plan["manifest_digest"], **lease}
    if not rels and not (args.prune_empty_tauri_target and plan["empty_tauri_target_dirs_count"]):
        return 0, {"mode": "apply", "ok": True, "status": "NOTHING_TO_PROMOTE", "mode_only_unchanged_skipped_count": plan["mode_only_unchanged_skipped_count"]}
    if not hmac.compare_digest(read_confirmation(plan, args.confirm_phrase).encode("utf-8"), plan["confirm_phrase"].encode("utf-8")):
        return 2, {"mode": "apply", "ok": False, "error": "CONFIRMATION_PHRASE_MISMATCH", "written": []}
    held.enter_context(deferred_signals())  # from here until the outcome is printed
    written = apply_plan(stage, ws, plan)
    pruned, prune_errors = prune_empty_tauri_target(ws) if args.prune_empty_tauri_target else ([], [])
    return (1 if prune_errors else 0), {"mode": "apply", "ok": not prune_errors, "status": "STAGE_PROMOTED", "written": written,
                                        "pruned_dirs": pruned, "prune_errors": prune_errors, "manifest_digest": plan["manifest_digest"],
                                        "mode_only_unchanged_skipped_count": plan["mode_only_unchanged_skipped_count"],
                                        "next": "run --verify and a plain ./nomos status, then seal at the owner TTY: ./nomos status --seal <EVENT>"}


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = _parse_args(argv)
    with contextlib.ExitStack() as held:  # _run holds DEFERRED_SIGNALS once confirmed; they are delivered after the print below
        try:
            code, out = _run(args, held)
        except (OSError, ValueError, RuntimeError) as exc:
            code, out = 2, {"ok": False, "error": f"{type(exc).__name__}:{exc}"}
        except KeyboardInterrupt:  # only reachable before the write phase: SIGINT is held from there on
            code, out = 2, {"ok": False, "error": "INTERRUPTED_BEFORE_WRITE", "written": []}
        print(json.dumps(out, indent=2, sort_keys=True), flush=True)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
