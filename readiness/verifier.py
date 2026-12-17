#!/opt/homebrew/bin/python3 -I
"""
Nomos-42 Deterministic Readiness Oracle (`readiness/verifier.py` — `F74`).
Verifies 100% of `governance/REQUIREMENTS_LOCK.json` via 5 mechanistic checks:
1. Genesis Lock Integrity (`verify_genesis_completeness`)
2. Regular Non-Empty File Presence (0 symlinks)
3. AST Anti-Stub Inspection (bans `NotImplementedError`, stub markers, and empty Python functions)
4. Callable Symbol Resolution & Live `unittest` Suite Execution (`Exit 0` only at `100.0%`)
5. Directory-Wide Sweep (`directory_sweep_violations`): every `.py` in `SWEEP_PYTHON_DIRS` (`<= 380` LOC, AST anti-stub) and `.rs` in
   `SWEEP_RUST_DIR` (`<= 350` LOC) is a regular, unlinked file `<= 1 MiB`, so unlocked modules fail `all_verified` too.
"""

from __future__ import annotations

import ast
import importlib
import io
import json
import os
import stat
import sys
import time
import unittest
from pathlib import Path
from typing import Any

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from readiness.verify_genesis import symlinked_component, verify_genesis_completeness  # noqa: E402

ALLOWED_TRIVIAL_METHODS: frozenset[str] = frozenset({"log_message", "tearDown", "setUp"})
MAX_NON_TEST_MODULE_LOC: int = 380
MAX_RUST_MODULE_LOC: int = 350
SWEEP_PYTHON_DIRS: tuple[str, ...] = ("engine", "bootstrap", "cloud", "arena", "readiness", "standards", "shields")
SWEEP_RUST_DIR: str = "apps/desktop_shell/src-tauri/src"
MAX_SWEEP_FILE_BYTES: int = 1_048_576


def _is_hollow_stmt(stmt: ast.stmt) -> bool:
    if isinstance(stmt, ast.Pass):
        return True
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and stmt.value.value is Ellipsis
    )


def _strip_docstring(stmts: list[ast.stmt]) -> list[ast.stmt]:
    if (
        stmts
        and isinstance(stmts[0], ast.Expr)
        and isinstance(stmts[0].value, ast.Constant)
        and isinstance(stmts[0].value.value, str)
    ):
        return stmts[1:]
    return stmts


def ast_anti_stub_violations(py_path: Path) -> list[str]:
    """Inspect a Python module AST to reject `NotImplementedError`, stub markers, or hollow functions/classes."""
    try:
        src = py_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return [f"UNREADABLE_FILE:{type(exc).__name__}"]
    violations: list[str] = []
    stub_marker = "PLACEHOLDER" + "_STUB"
    todo_marker = "#" + " TO" + "DO:"
    if stub_marker in src or todo_marker in src:
        violations.append("STUB_COMMENT_MARKER_PRESENT")

    try:
        tree = ast.parse(src, filename=str(py_path))
    except SyntaxError as exc:
        return [f"SYNTAX_ERROR:{exc}"]
    except (MemoryError, RecursionError, ValueError) as exc:  # pathological nesting must fail closed, never raise
        return [f"AST_PARSE_FAILED:{type(exc).__name__}"]

    for node in ast.walk(tree):
        if isinstance(node, ast.Raise) and node.exc is not None:
            exc_node = node.exc.func if isinstance(node.exc, ast.Call) else node.exc
            exc_name = (
                exc_node.id
                if isinstance(exc_node, ast.Name)
                else (exc_node.attr if isinstance(exc_node, ast.Attribute) else "")
            )
            if exc_name in ("NotImplementedError", "NotImplemented"):
                violations.append(f"L{node.lineno}:RAISES_NOT_IMPLEMENTED_ERROR")
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name not in ALLOWED_TRIVIAL_METHODS:
            body = _strip_docstring(list(node.body))
            if not body:
                violations.append(f"L{node.lineno}:HOLLOW_DOCSTRING_ONLY_FUNCTION:{node.name}")
            elif all(_is_hollow_stmt(s) for s in body):
                kind = "HOLLOW_PASS_FUNCTION" if any(isinstance(s, ast.Pass) for s in body) else "HOLLOW_ELLIPSIS_FUNCTION"
                violations.append(f"L{node.lineno}:{kind}:{node.name}")
        if isinstance(node, ast.ClassDef) and not node.bases:
            cbody = _strip_docstring(list(node.body))
            if not cbody or all(_is_hollow_stmt(s) for s in cbody):
                violations.append(f"L{node.lineno}:HOLLOW_CLASS:{node.name}")
    return violations


def _sweep_tree(ws: Path, rel_dir: str, suffix: str, violations: list[str]) -> list[tuple[str, Path]]:
    """Every `suffix` file under `rel_dir`: no dir skipped, no link followed, any symlinked parent fails the tree."""
    root = ws / rel_dir
    if symlinked_component(ws, rel_dir) or not root.is_dir():
        violations.append(f"SWEEP_DIR_MISSING_OR_SYMLINK:{rel_dir}")
        return []
    found: list[tuple[str, Path]] = []
    unreadable = lambda e: violations.append(f"SWEEP_UNREADABLE_DIR:{os.path.relpath(e.filename, ws)}:{type(e).__name__}")  # noqa: E731
    for dirpath, dirnames, filenames in os.walk(root, onerror=unreadable, followlinks=False):  # default onerror skips silently
        here = Path(dirpath)
        links = sorted(d for d in dirnames if (here / d).is_symlink())
        violations.extend(f"SWEEP_SYMLINK_DIR:{(here / d).relative_to(ws).as_posix()}" for d in links)
        dirnames[:] = sorted(set(dirnames) - set(links))
        for name in sorted(n for n in filenames if n.endswith(suffix)):
            fp = here / name
            rel = fp.relative_to(ws).as_posix()
            try:
                st = os.lstat(fp)
            except OSError as exc:  # vanished or unstatable between listing and inspection
                violations.append(f"SWEEP_UNSTATABLE_FILE:{rel}:{type(exc).__name__}")
                continue
            kind = ("SYMLINK_FILE" if stat.S_ISLNK(st.st_mode) else "NON_REGULAR_FILE" if not stat.S_ISREG(st.st_mode)
                    else "HARDLINK_FILE" if st.st_nlink > 1 else "FILE_TOO_LARGE" if st.st_size > MAX_SWEEP_FILE_BYTES else "")
            if kind:
                violations.append(f"SWEEP_{kind}:{rel}")
            else:
                found.append((rel, fp))
    return found


def _count_loc(rel: str, fp: Path, violations: list[str], prefix: str = "") -> int | None:
    """UTF-8 line count, or None after recording an unreadable file as a violation (fail closed, never raise)."""
    try:
        return len(fp.read_text(encoding="utf-8").splitlines())
    except (OSError, UnicodeDecodeError) as exc:
        violations.append(f"{prefix}UNREADABLE_FILE:{rel}:{type(exc).__name__}")
        return None


def directory_sweep_violations(workspace_root: Path) -> dict[str, Any]:
    """Regular-file, LOC and AST anti-stub sweep over every Python and Tauri Rust source in the swept directories."""
    ws = Path(workspace_root).resolve()
    violations: list[str] = []
    py_files = [f for d in SWEEP_PYTHON_DIRS for f in _sweep_tree(ws, d, ".py", violations)]
    rs_files = _sweep_tree(ws, SWEEP_RUST_DIR, ".rs", violations)
    for rel, fp in py_files:
        if (loc := _count_loc(rel, fp, violations, "SWEEP_")) is None:
            continue
        if loc > MAX_NON_TEST_MODULE_LOC:
            violations.append(f"SWEEP_PY_LOC_EXCEEDED:{rel}:{loc}>{MAX_NON_TEST_MODULE_LOC}")
        violations.extend(f"SWEEP_AST_STUB:{rel}:{v}" for v in ast_anti_stub_violations(fp))
    for rel, fp in rs_files:
        if (loc := _count_loc(rel, fp, violations, "SWEEP_")) is not None and loc > MAX_RUST_MODULE_LOC:
            violations.append(f"SWEEP_RS_LOC_EXCEEDED:{rel}:{loc}>{MAX_RUST_MODULE_LOC}")
    return {"python_files_checked": len(py_files), "rust_files_checked": len(rs_files), "violations": violations, "ok": not violations}


class ReadinessOracle:
    """Pure CLI readiness verifier computing exact `VERIFIED_COMPLETE / TOTAL` completion."""

    def __init__(self, workspace_root: Path | None = None) -> None:
        self.workspace_root = Path(workspace_root or ROOT).resolve()
        self.lock_path = self.workspace_root / "governance" / "REQUIREMENTS_LOCK.json"

    def _run_test_module(self, test_rel_path: str, cache: dict[str, tuple[bool, int, str]]) -> tuple[bool, int, str]:
        if test_rel_path in cache:
            return cache[test_rel_path]
        test_file = self.workspace_root / test_rel_path
        if not test_file.is_file():
            cache[test_rel_path] = (False, 0, f"MISSING_TEST_FILE:{test_rel_path}")
            return cache[test_rel_path]

        loader = unittest.TestLoader()
        suite = loader.discover(
            start_dir=str(test_file.parent),
            pattern=test_file.name,
            top_level_dir=str(self.workspace_root),
        )
        buf = io.StringIO()
        runner = unittest.TextTestRunner(stream=buf, verbosity=0)
        res = runner.run(suite)
        ok = res.wasSuccessful() and res.testsRun > 0
        summary = "PASS" if ok else f"FAIL(runs={res.testsRun},err={len(res.errors)},fail={len(res.failures)})"
        cache[test_rel_path] = (ok, res.testsRun, summary)
        return cache[test_rel_path]

    def verify_all(self, *, run_tests: bool = True) -> dict[str, Any]:
        t0 = time.perf_counter()
        genesis = verify_genesis_completeness(self.workspace_root)
        if not genesis["genesis_complete"]:
            return {
                "all_verified": False,
                "genesis": genesis,
                "verified_count": 0,
                "total_count": genesis.get("atomic_requirements_count", 0),
                "completion_percent": 0.0,
                "requirements_status": [],
            }

        lock = json.loads(self.lock_path.read_text(encoding="utf-8"))
        reqs = list(lock.get("requirements", []))
        test_cache: dict[str, tuple[bool, int, str]] = {}
        results: list[dict[str, Any]] = []
        verified_count = 0

        for req in reqs:
            rid = str(req["req_id"])
            issues: list[str] = []

            for rel_f in req.get("required_files", []):
                fp = self.workspace_root / rel_f
                if not fp.exists():
                    issues.append(f"MISSING_FILE:{rel_f}")
                    continue
                st = os.lstat(fp)
                if stat.S_ISLNK(st.st_mode):
                    issues.append(f"SYMLINK_FORBIDDEN:{rel_f}")
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
                    issues.append(f"HARDLINK_FORBIDDEN:{rel_f}")
                    continue
                if st.st_size == 0 and not rel_f.endswith("__init__.py"):
                    issues.append(f"EMPTY_FILE:{rel_f}")
                    continue
                if rel_f.endswith(".py") and not rel_f.startswith("tests/"):
                    loc_count = _count_loc(rel_f, fp, issues)
                    if loc_count is not None and loc_count > MAX_NON_TEST_MODULE_LOC:
                        issues.append(f"MODULE_LOC_EXCEEDED:{rel_f}:{loc_count}>{MAX_NON_TEST_MODULE_LOC}")
                    for v in ast_anti_stub_violations(fp):
                        issues.append(f"AST_STUB:{rel_f}:{v}")

            for sym_spec in req.get("required_python_symbols", []):
                mod_name, _, attr_name = str(sym_spec).partition(":")
                try:
                    mod = importlib.import_module(mod_name)
                    obj = getattr(mod, attr_name, None)
                    if obj is None:
                        issues.append(f"MISSING_SYMBOL:{sym_spec}")
                except Exception as exc:  # noqa: BLE001
                    issues.append(f"IMPORT_ERROR:{sym_spec}:{type(exc).__name__}:{exc}")

            test_mod = str(req.get("test_module", ""))
            tests_run = 0
            if run_tests and test_mod and not issues:
                t_ok, tests_run, t_msg = self._run_test_module(test_mod, test_cache)
                if not t_ok:
                    issues.append(f"TEST_FAILED:{test_mod}:{t_msg}")

            passed = len(issues) == 0
            if passed:
                verified_count += 1
            results.append(
                {
                    "req_id": rid,
                    "phase": req.get("phase"),
                    "pillar": req.get("pillar"),
                    "status": "VERIFIED_COMPLETE" if passed else "INCOMPLETE",
                    "tests_executed": tests_run,
                    "issues": issues,
                }
            )

        sweep = directory_sweep_violations(self.workspace_root)
        total = len(reqs)
        pct = round((verified_count / total) * 100.0, 2) if total else 0.0
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "all_verified": verified_count == total and total > 0 and sweep["ok"],
            "verified_count": verified_count,
            "total_count": total,
            "completion_percent": pct,
            "genesis": genesis,
            "directory_sweep": sweep,
            "elapsed_ms": elapsed_ms,
            "requirements_status": results,
        }


def main() -> int:
    os.umask(0o077)
    skip_tests = "--no-tests" in sys.argv
    rep = ReadinessOracle(ROOT).verify_all(run_tests=not skip_tests)
    print(json.dumps(rep, indent=2, sort_keys=True))
    return 0 if rep["all_verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
