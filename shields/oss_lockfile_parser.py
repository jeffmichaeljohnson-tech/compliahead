"""Lockfile & package.json parser helper for OSS license inventory.

Handles package-lock.json v1/v2/v3, requirements.txt (extras/specifiers/VCS), and package.json.
Conformity: NOT CLAIMED. Deterministic bounded parsing; never executes package code.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Callable

from shields.spdx_expression_ast import UNLICENSED_OR_CUSTOM_HOLD, evaluate_spdx_expression

inferred_anger_or_yelling: bool = False

_REQ_PIN_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:(===|==|!=|<=|>=|~=|<(?!<)|>(?!>))\s*([A-Za-z0-9._+\-*!]+))?"
)
_EGG_RE = re.compile(r"#egg=([A-Za-z0-9._-]+)")
_MISSING_LOCK_META: dict[str, Any] = {
    "state": UNLICENSED_OR_CUSTOM_HOLD, "allowed": False, "review_required": True,
    "elected_license": "", "licenses": [], "reason": "MISSING_LOCKFILE_LICENSE",
}


def _extract_license_str(meta: dict[str, Any]) -> str:
    lic = meta.get("license")
    if isinstance(lic, str):
        return lic.strip()
    if isinstance(lic, dict) and isinstance(lic.get("type"), str):
        return lic["type"].strip()
    lics = meta.get("licenses")
    if isinstance(lics, list) and lics:
        parts = [it["type"].strip() for it in lics if isinstance(it, dict) and isinstance(it.get("type"), str) and it["type"].strip()]
        if parts:
            return " OR ".join(parts) if len(parts) > 1 else parts[0]
    return ""


def parse_package_json_license(text: str) -> tuple[str, str, str]:
    """Return (name, version, license_str) from a package.json payload."""
    try:
        data = json.loads(text)
    except ValueError:
        return "", "", ""
    if not isinstance(data, dict):
        return "", "", ""
    return str(data.get("name") or ""), str(data.get("version") or ""), _extract_license_str(data)


def _pypi_row(name: str, version: str, rel_path: str, sha: str) -> dict[str, Any]:
    return {"ecosystem": "pypi", "name": name, "version": version, "path": rel_path, "declared_license": "", "source_sha256": sha, **_MISSING_LOCK_META}


def _npm_row(pkg_name: str, meta: dict[str, Any], rel_path: str, sha: str, *, commercial: bool) -> dict[str, Any]:
    lic = _extract_license_str(meta)
    row: dict[str, Any] = {"ecosystem": "npm", "name": pkg_name, "version": str(meta.get("version") or ""), "path": rel_path, "declared_license": lic, "source_sha256": sha}
    row.update(evaluate_spdx_expression(lic, commercial=commercial) if lic else _MISSING_LOCK_META)
    return row


def _parse_npm_v1_deps(deps: dict[str, Any], rel_path: str, sha: str, *, commercial: bool, out: list[dict[str, Any]], max_packages: int) -> bool:
    stack: list[tuple[str, dict[str, Any]]] = [(k, v) for k, v in deps.items() if isinstance(v, dict)]
    while stack:
        pkg_name, meta = stack.pop(0)
        if len(out) >= max_packages:
            return True
        out.append(_npm_row(pkg_name, meta, rel_path, sha, commercial=commercial))
        nested = meta.get("dependencies")
        if isinstance(nested, dict):
            stack.extend((nk, nv) for nk, nv in nested.items() if isinstance(nv, dict))
    return False


def parse_lockfile_packages(
    ws: Path, rel_path: str, *, read_text_fn: Callable[[Path, Path, int], tuple[str, str, str]],
    max_bytes: int, max_packages: int, commercial: bool = True,
) -> tuple[list[dict[str, Any]], bool, list[str]]:
    """Return (packages, truncated, unreadable_lockfiles) for a lockfile inside ws."""
    text, sha, err = read_text_fn(ws / rel_path, ws, max_bytes)
    if err:
        return [], True, [f"{rel_path}:{err}"]
    if not text:
        return [], False, []
    pkgs: list[dict[str, Any]] = []
    truncated = False
    name = Path(rel_path).name.casefold()
    if name == "package-lock.json":
        try:
            doc = json.loads(text)
        except ValueError:
            return [], True, [f"{rel_path}:MALFORMED_JSON"]
        if not isinstance(doc, dict):
            return [], True, [f"{rel_path}:INVALID_LOCKFILE_ROOT"]
        if isinstance(doc.get("packages"), dict):
            for k, meta in doc["packages"].items():
                if not k or not isinstance(meta, dict):
                    continue
                if len(pkgs) >= max_packages:
                    truncated = True
                    break
                pkgs.append(_npm_row(k.split("node_modules/")[-1], meta, rel_path, sha, commercial=commercial))
        elif isinstance(doc.get("dependencies"), dict):
            truncated = _parse_npm_v1_deps(doc["dependencies"], rel_path, sha, commercial=commercial, out=pkgs, max_packages=max_packages)
    elif name == "requirements.txt":
        for raw_line in text.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.startswith(("-e ", "--editable ")) or "://" in stripped or stripped.startswith("git+"):
                if egg_m := _EGG_RE.search(stripped):
                    if len(pkgs) >= max_packages:
                        truncated = True
                        break
                    pkgs.append(_pypi_row(egg_m.group(1), "vcs", rel_path, sha))
                continue
            if stripped.startswith("-"):
                continue
            clean = re.split(r"\s+#", stripped, maxsplit=1)[0].split(";", 1)[0].strip()
            if m := _REQ_PIN_RE.match(clean):
                if len(pkgs) >= max_packages:
                    truncated = True
                    break
                pkgs.append(_pypi_row(m.group(1), m.group(3) or "", rel_path, sha))
    return pkgs, truncated, []


__all__ = ["parse_lockfile_packages", "parse_package_json_license"]
