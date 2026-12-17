"""
Nomos-42 ExtensionRegistry: manifest, static audit and Owner activation for extensions/ packs.

- compute_digests(): live SHA-256 of every extensions/**/*.py file.
- audit_all_extensions(): per file, <= 300 LOC; AST checks via `extensions.ast_sandbox_auditor`;
  engine.HardenedExtensionGuard.verify_extension_file(); clean import; every pack reports ENABLED
  is False. Digest pinning applies in activate_pack().
- activate_pack(): Owner supplies a SHA-256 pin for every file of the pack; each pin is checked
  by HardenedExtensionGuard before ENABLED is set to True for the current process only.

engine is imported lazily inside methods: importing it runs engine/__init__.py, which sets the
process umask and removes '' / '.' from the front of sys.path.
"""

from __future__ import annotations

import hashlib
import importlib
from pathlib import Path
from typing import Any

from extensions import PACK_NAMES
from extensions.ast_sandbox_auditor import (
    MAX_EXTENSION_LOC,
    _FullModuleVisitor,
    _ImportTimeVisitor,
    audit_extension_ast,
)

EXTENSIONS_ROOT = Path(__file__).resolve().parent

__all__ = [
    "EXTENSIONS_ROOT",
    "MAX_EXTENSION_LOC",
    "ExtensionRegistry",
    "_FullModuleVisitor",
    "_ImportTimeVisitor",
    "audit_extension_ast",
]


class ExtensionRegistry:
    """Manifest and audit surface for default-disabled extension packs."""

    def __init__(self, extensions_root: Path | None = None) -> None:
        self.root = Path(extensions_root or EXTENSIONS_ROOT).resolve()
        self.workspace_root = self.root.parent

    def list_python_files(self) -> list[Path]:
        files = []
        for p in sorted(self.root.rglob("*.py")):
            if "__pycache__" in p.parts:
                continue
            if p.is_symlink():
                raise PermissionError(f"RF-SEC-02_SYMLINK_IN_EXTENSIONS: {p}")
            files.append(p)
        return files

    def _rel(self, path: Path) -> str:
        return path.relative_to(self.workspace_root).as_posix()

    def _module_name(self, path: Path) -> str:
        parts = list(path.relative_to(self.workspace_root).with_suffix("").parts)
        if parts[-1] == "__init__":
            parts = parts[:-1]
        return ".".join(parts)

    def compute_digests(self) -> dict[str, str]:
        return {self._rel(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in self.list_python_files()}

    def pack_files(self, pack: str) -> list[Path]:
        if pack not in PACK_NAMES:
            raise ValueError(f"Unknown extension pack: {pack}")
        return [p for p in self.list_python_files() if p.relative_to(self.root).parts[0] == pack]

    def list_packs(self) -> list[dict[str, Any]]:
        packs = []
        for name in PACK_NAMES:
            mod = importlib.import_module(f"extensions.{name}")
            packs.append(
                {
                    "pack": name,
                    "status": "ENABLED_BY_OWNER" if getattr(mod, "ENABLED", False) is True else "DISABLED_BY_DEFAULT",
                    "description": str(getattr(mod, "DESCRIPTION", "")),
                    "files": [self._rel(p) for p in self.pack_files(name)],
                }
            )
        return packs

    @staticmethod
    def static_violations(path: Path) -> list[str]:
        return audit_extension_ast(Path(path))

    def audit_all_extensions(self) -> dict[str, Any]:
        from engine import HardenedExtensionGuard

        files_report: list[dict[str, Any]] = []
        all_violations: list[str] = []
        for path in self.list_python_files():
            rel = self._rel(path)
            raw = path.read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            violations = self.static_violations(path)
            try:
                HardenedExtensionGuard.verify_extension_file(path, digest, False)
            except PermissionError as exc:
                violations.append(f"HARDENED_EXTENSION_GUARD: {exc}")
            try:
                importlib.import_module(self._module_name(path))
            except Exception as exc:  # noqa: BLE001 - report any import failure
                violations.append(f"IMPORT_FAILED: {type(exc).__name__}: {exc}")
            files_report.append(
                {"path": rel, "sha256": digest, "loc": len(raw.decode("utf-8").splitlines()), "violations": violations}
            )
            all_violations.extend(f"{rel}: {v}" for v in violations)
        packs = self.list_packs()
        for p in packs:
            if p["status"] != "DISABLED_BY_DEFAULT":
                all_violations.append(f"extensions/{p['pack']}: ENABLED is not False at audit time")
        top = importlib.import_module("extensions")
        if getattr(top, "ENABLED_BY_DEFAULT", True) is not False:
            all_violations.append("extensions/__init__.py: ENABLED_BY_DEFAULT is not False")
        return {
            "status": "PASS" if not all_violations else "FAIL",
            "files_checked": len(files_report),
            "max_loc": max((f["loc"] for f in files_report), default=0),
            "loc_cap": MAX_EXTENSION_LOC,
            "packs": packs,
            "files": files_report,
            "violations": all_violations,
            "notes": [
                "HardenedExtensionGuard was called with each file's live digest; digest pinning is enforced in activate_pack().",
            ],
        }

    def activate_pack(
        self, pack: str, owner_pinned_sha256: dict[str, str], owner_stepup_approved: bool = False
    ) -> dict[str, Any]:
        """Enable a pack for this process after Owner-pinned SHA-256 verification of every file."""
        from engine import HardenedExtensionGuard

        files = self.pack_files(pack)
        expected = {self._rel(p) for p in files}
        if set(owner_pinned_sha256) != expected:
            raise PermissionError(f"EXTENSION_PIN_SET_MISMATCH: pins must cover exactly {sorted(expected)}")
        for path in files:
            HardenedExtensionGuard.verify_extension_file(
                path, owner_pinned_sha256[self._rel(path)], bool(owner_stepup_approved)
            )
            violations = self.static_violations(path)
            if violations:
                raise PermissionError(f"EXTENSION_STATIC_AUDIT_FAILED: {self._rel(path)}: {violations}")
        mod = importlib.import_module(f"extensions.{pack}")
        mod.ENABLED = True
        return {
            "pack": pack,
            "status": "ENABLED_BY_OWNER",
            "scope": "current process only",
            "pins": dict(sorted(owner_pinned_sha256.items())),
        }

    @staticmethod
    def deactivate_pack(pack: str) -> None:
        if pack not in PACK_NAMES:
            raise ValueError(f"Unknown extension pack: {pack}")
        importlib.import_module(f"extensions.{pack}").ENABLED = False
