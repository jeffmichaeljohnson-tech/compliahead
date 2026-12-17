"""
AST Sandbox Static Auditor for Nomos-42 Tier-B Extension Packs (`extensions/ast_sandbox_auditor.py`).
Enforces `MAX_EXTENSION_LOC = 300`, `_ImportTimeVisitor`, and `_FullModuleVisitor` with alias tracking.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

MAX_EXTENSION_LOC: int = 300

_ALWAYS_BANNED_CALLS: frozenset[str] = frozenset(
    {"__import__", "eval", "exec", "setattr", "delattr", "__subclasses__", "putenv", "unsetenv"}
)
_IMPORT_TIME_CALL_DENYLIST: frozenset[str] = frozenset(
    {
        "Thread", "Timer", "Process", "Popen", "run", "call", "check_call", "check_output",
        "system", "spawnl", "spawnv", "fork", "start_new_thread", "serve_forever",
        "socket", "create_connection", "urlopen", "putenv", "unsetenv", "import_module", "open",
    }
)
_MUTATING_METHODS: frozenset[str] = frozenset(
    {"insert", "append", "extend", "remove", "pop", "clear", "update", "setdefault", "__setitem__", "__delitem__"}
)


class _BaseSandboxVisitor(ast.NodeVisitor):
    """Shared alias-aware AST sandbox visitor banning dynamic code/attribute/environment escapes."""

    def __init__(self, stdlib: frozenset[str] | None = None) -> None:
        self.stdlib: frozenset[str] = stdlib if stdlib is not None else frozenset(sys.stdlib_module_names)
        self.mod_aliases: dict[str, str] = {}
        self.sym_aliases: dict[str, tuple[str, str]] = {}
        self.violations: list[str] = []

    def _record(self, msg: str) -> None:
        if msg not in self.violations:
            self.violations.append(msg)

    def _resolve_pair(self, node: ast.AST) -> tuple[str, str] | None:
        if isinstance(node, ast.Name):
            return self.sym_aliases.get(node.id)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            base_mod = self.mod_aliases.get(node.value.id, node.value.id)
            return (base_mod.split(".")[0], node.attr)
        return None

    def _is_protected_state(self, node: ast.AST) -> str | None:
        pair = self._resolve_pair(node)
        if pair == ("sys", "path"):
            return "sys.path"
        if pair == ("os", "environ"):
            return "os.environ"
        return None

    def _canonical_call_name(self, func: ast.AST) -> tuple[str, str]:
        if isinstance(func, ast.Name):
            return self.sym_aliases.get(func.id, ("", func.id))
        if isinstance(func, ast.Attribute):
            if isinstance(func.value, ast.Name):
                base_mod = self.mod_aliases.get(func.value.id, func.value.id)
                return base_mod.split(".")[0], func.attr
            return "<expr>", func.attr
        return "", ""

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.mod_aliases[alias.asname or alias.name.split(".")[0]] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level >= 2:
            self._record(f"L{node.lineno}: parent-package relative import (level={node.level}) is forbidden")
        elif node.level == 0 and node.module:
            root_mod = node.module.split(".")[0]
            for alias in node.names:
                local = alias.asname or alias.name
                self.sym_aliases[local] = (root_mod, alias.name)
                if node.module == "importlib" and alias.name == "util":
                    self.mod_aliases[local] = "importlib.util"
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr == "__subclasses__":
            self._record(f"L{node.lineno}: access to '__subclasses__' is forbidden")
        self.generic_visit(node)

    def _check_target(self, target: ast.AST, lineno: int) -> None:
        base = target.value if isinstance(target, ast.Subscript) else target
        protected = self._is_protected_state(base)
        if protected is not None:
            self._record(f"L{lineno}: {protected} mutation is forbidden")

    def _bind_simple_alias(self, target: ast.AST, value: ast.AST) -> None:
        if not isinstance(target, ast.Name):
            return
        pair = self._resolve_pair(value)
        if pair is not None:
            self.sym_aliases[target.id] = pair
        elif isinstance(value, ast.Name) and value.id in _ALWAYS_BANNED_CALLS | {"open", "compile"}:
            self.sym_aliases[target.id] = ("builtins", value.id)

    def visit_Assign(self, node: ast.Assign) -> None:
        for t in node.targets:
            self._check_target(t, node.lineno)
            self._bind_simple_alias(t, node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self._check_target(node.target, node.lineno)
        if node.value is not None:
            self._bind_simple_alias(node.target, node.value)
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self._check_target(node.target, node.lineno)
        self.generic_visit(node)

    def visit_Delete(self, node: ast.Delete) -> None:
        for t in node.targets:
            self._check_target(t, node.lineno)
        self.generic_visit(node)

    def _check_common_call(self, node: ast.Call) -> tuple[str, str]:
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr in _MUTATING_METHODS:
            protected = self._is_protected_state(func.value)
            if protected is not None:
                self._record(f"L{node.lineno}: {protected}.{func.attr}() mutation is forbidden")
        mod_name, name = self._canonical_call_name(func)
        if name in _ALWAYS_BANNED_CALLS:
            self._record(f"L{node.lineno}: call to '{name}' is forbidden")
        elif name == "compile" and mod_name != "re":
            self._record(f"L{node.lineno}: call to 'compile' is forbidden")
        elif name == "open" and mod_name != "os":
            self._record(f"L{node.lineno}: call to 'open' is forbidden (use symlink-safe os.open)")
        return mod_name, name

    def visit_Call(self, node: ast.Call) -> None:
        self._check_common_call(node)
        self.generic_visit(node)


class _ImportTimeVisitor(_BaseSandboxVisitor):
    """Enforces import-time (`fn_depth == 0`) purity plus banned sandbox primitives and alias tracking."""

    def __init__(self, stdlib: frozenset[str] | None = None) -> None:
        super().__init__(stdlib)
        self.fn_depth = 0

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.fn_depth += 1
        self.generic_visit(node)
        self.fn_depth -= 1

    visit_AsyncFunctionDef = visit_FunctionDef  # type: ignore[assignment]
    visit_Lambda = visit_FunctionDef  # type: ignore[assignment]

    def _check_module(self, name: str, lineno: int) -> None:
        root = name.split(".")[0]
        if self.fn_depth == 0 and root not in self.stdlib and root not in ("__future__", "extensions"):
            self._record(f"L{lineno}: import-time non-stdlib import '{name}' (import it lazily inside a function)")

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self._check_module(alias.name, node.lineno)
        super().visit_Import(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level == 0 and node.module:
            self._check_module(node.module, node.lineno)
        super().visit_ImportFrom(node)

    def visit_Call(self, node: ast.Call) -> None:
        _, name = self._check_common_call(node)
        if self.fn_depth == 0 and name in _IMPORT_TIME_CALL_DENYLIST:
            self._record(f"L{node.lineno}: import-time call to '{name}'")
        self.generic_visit(node)


class _FullModuleVisitor(_BaseSandboxVisitor):
    """Audits every scope in an extension module for banned primitives and aliased state mutations."""


def audit_extension_ast(target: Path | str, *, max_loc: int = MAX_EXTENSION_LOC) -> list[str]:
    """Run LOC cap + `_ImportTimeVisitor` + `_FullModuleVisitor` over an extension file or source."""
    if isinstance(target, Path):
        src, filename = target.read_text(encoding="utf-8"), str(target)
    elif "\n" not in target and len(target) <= 512 and Path(target).is_file():
        src, filename = Path(target).read_text(encoding="utf-8"), target
    else:
        src, filename = str(target), "<extension>"
    violations: list[str] = [f"LOC_CAP_EXCEEDED: {len(src.splitlines())} > {max_loc}"] if len(src.splitlines()) > max_loc else []
    try:
        tree = ast.parse(src, filename=filename)
    except SyntaxError as exc:
        return violations + [f"SYNTAX_ERROR: {exc}"]
    stdlib = frozenset(sys.stdlib_module_names)
    imp_v, full_v = _ImportTimeVisitor(stdlib), _FullModuleVisitor(stdlib)
    imp_v.visit(tree)
    full_v.visit(tree)
    for msg in (*imp_v.violations, *full_v.violations):
        if msg not in violations:
            violations.append(msg)
    return violations
