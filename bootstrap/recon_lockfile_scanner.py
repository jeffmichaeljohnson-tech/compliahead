"""Lockfile license extraction and placeholder-aware secret match enrichment (`<= 160` LOC)."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

_PLACEHOLDER_FILENAMES: frozenset[str] = frozenset({
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
})

_PLACEHOLDER_TOKEN_RE = re.compile(
    r"(?:your[-_]?key|replace[-_]?me|placeholder|example|changeme|dummy|sample|xxxx|<[^>]+>|insert[-_]?here)",
    re.IGNORECASE,
)


def is_placeholder_secret_match(rel_posix: str, matched_value: str, line_text: str) -> bool:
    """Return True when a regex hit is clearly an example/template placeholder rather than a real credential."""
    name = rel_posix.rsplit("/", 1)[-1].lower()
    if name in _PLACEHOLDER_FILENAMES:
        return True
    if _PLACEHOLDER_TOKEN_RE.search(matched_value):
        return True
    low_line = line_text.lower()
    if name.startswith(".env.") and ("example" in low_line or "replace_me" in low_line or "your-" in low_line):
        return True
    return False


def build_redacted_secret_exposures(
    rel_posix: str, text: str, secret_regexes: tuple[tuple[str, re.Pattern[str]], ...]
) -> list[dict[str, Any]]:
    """Return redacted secret findings (`path`, `line`, `digest_6`, `kind`, NEVER raw values)."""
    findings: list[dict[str, Any]] = []
    for sec_kind, sec_re in secret_regexes:
        for match in sec_re.finditer(text):
            val = match.group(0)
            line_start = text.rfind("\n", 0, match.start()) + 1
            line_end = text.find("\n", match.end())
            line_text = text[line_start:] if line_end == -1 else text[line_start:line_end]
            if is_placeholder_secret_match(rel_posix, val, line_text):
                continue
            line_no = text.count("\n", 0, match.start()) + 1
            digest_6 = hashlib.sha256(val.encode("utf-8")).hexdigest()[:6]
            findings.append({
                "path": rel_posix,
                "kind": sec_kind,
                "line": line_no,
                "digest_6": digest_6,
                "classification": "SUSPECTED_SECURITY_EXPOSURE",
            })
            break
    return findings


def _extract_from_package_lock(text: str) -> list[str]:
    out: list[str] = []
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        return out
    if not isinstance(doc, dict):
        return out
    packages = doc.get("packages")
    if isinstance(packages, dict):
        for meta in packages.values():
            if isinstance(meta, dict):
                lic = meta.get("license")
                if isinstance(lic, str) and lic.strip():
                    out.append(lic.strip())
    deps = doc.get("dependencies")
    if isinstance(deps, dict):
        for meta in deps.values():
            if isinstance(meta, dict):
                lic = meta.get("license")
                if isinstance(lic, str) and lic.strip():
                    out.append(lic.strip())
    return out


_TOML_LICENSE_RE = re.compile(r'^\s*license\s*=\s*"([^"]+)"', re.MULTILINE)


def extract_manifest_and_lockfile_licenses(rel_posix: str, text: str) -> list[str]:
    """Extract declared licenses from manifests and lockfiles (`package.json`, `package-lock.json`, `Cargo.lock`, `poetry.lock`, `uv.lock`)."""
    name = Path(rel_posix).name.lower()
    if name == "package-lock.json":
        return _extract_from_package_lock(text)
    if name == "package.json":
        try:
            doc = json.loads(text)
        except (ValueError, RecursionError):
            return []
        if not isinstance(doc, dict):
            return []
        lic = doc.get("license")
        return [lic.strip()] if isinstance(lic, str) and lic.strip() else []
    if name in ("pyproject.toml", "cargo.toml", "cargo.lock", "poetry.lock", "uv.lock"):
        return [m.group(1).strip() for m in _TOML_LICENSE_RE.finditer(text) if m.group(1).strip()]
    return []


def format_credential_finding(matches: list[dict], location_fn) -> tuple[str, str, list[str]]:
    """Build redacted credential finding summary, action, and example refs (`line` + `digest_6`)."""
    refs: list[str] = []
    for item in matches[:3]:
        loc = location_fn(item["path"], item.get("line"))
        if not loc:
            continue
        dig = str(item.get("digest_6") or "").strip()
        refs.append(f"{loc} (digest:{dig})" if dig else loc)
    paths = sorted({item["path"] for item in matches})
    digs = sorted({str(item.get("digest_6")) for item in matches if item.get("digest_6")})
    dig_note = f" Redacted digests: {', '.join('digest:' + d for d in digs[:3])}." if digs else ""
    evidence = f"Files matching a credential pattern: {len(paths)}.{dig_note} Raw values are hidden."
    action = "Move credentials to environment variables, add local env files to .gitignore, and rotate any exposed key."
    return evidence, action, refs


__all__ = [
    "build_redacted_secret_exposures",
    "extract_manifest_and_lockfile_licenses",
    "format_credential_finding",
    "is_placeholder_secret_match",
]
