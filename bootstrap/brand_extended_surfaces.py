"""
CompliAhead Extended Native & Package-Manager Brand/Version Drift Detector (`bootstrap/brand_extended_surfaces.py`).

Checks 12 native-app, installer and registry manifests against `governance/brand_tokens.json`. Called by
`bootstrap.brand_sync.verify_brand_surface_alignment`, which folds `extended_mismatches` into its own `mismatches`.

A surface that exists is always checked. It is refused if it, or any folder between the workspace and it, is a symlink, or
if it is a hardlink (`st_nlink != 1`) or not a regular file. A workspace holding any of the 12 (the repository always holds
`apps/desktop_shell/src-tauri/Cargo.toml`) must hold all 12, so deleting one surface cannot hide its drift. A copy holding
none of them, such as a tempdir with only the 21 core surfaces, checks none and reports `extended_checked_count == 0`.

Scope: this catches accidental drift and the second-value shapes listed in `_all_values`. It reads lines, not YAML, Ruby or
Kotlin, so a file written to mislead a line reader (for example a Ruby `=begin` block) is refused where noted, not parsed.
"""

from __future__ import annotations

import json
import os
import plistlib
import re
import stat
import tomllib
from pathlib import Path
from typing import Any, Callable
from xml.parsers.expat import ExpatError

inferred_anger_or_yelling: bool = False

_VERSION_RE: re.Pattern[str] = re.compile(r"(\d+)\.(\d{1,2})\.(\d{1,2})(?:-[0-9A-Za-z.-]+)?")


def _all_values(key: str, pattern: str, text: str) -> list[str] | None:
    """Values `pattern` captures on every non-comment line that names `key`; None when any such line has another shape.

    Comments are removed first (`/* */` blocks, whole-line and trailing `#` or `//`, keeping Ruby `#{...}`). A line names the
    key when the key regex matches in it, so `K : v`, a quoted `"K": v`, a flow mapping `{a: 1, K: v}` or `a.K = v` is
    refused rather than skipped. Quotes around a value are removed.
    """
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    lines = [re.sub(r"[ \t]+(?:#(?!\{)|//).*$", "", ln) for ln in text.splitlines() if not ln.lstrip().startswith(("#", "//"))]
    found = [re.fullmatch(pattern, ln) for ln in lines if ln.strip() and re.search(key, ln)]
    return None if not all(found) else [re.sub(r"^([\"'])(.*)\1$", r"\2", m[1]) for m in found if m]


def _only_value(key: str, pattern: str, text: str) -> str | None:
    """The value on the one line naming `key`, or None when it is absent, named twice or named in another shape."""
    values = _all_values(key, pattern, text)
    return values[0] if values and len(values) == 1 else None


def _key_paths(node: Any, prefix: str = "") -> set[str]:
    if isinstance(node, dict):
        out: set[str] = set()
        for key, value in node.items():
            out |= {f"{prefix}/{key}"} | _key_paths(value, f"{prefix}/{key}")
        return out
    if isinstance(node, list):
        return set().union(*(_key_paths(v, f"{prefix}[{i}]") for i, v in enumerate(node))) if node else set()
    return set()


def _build_number(version: str) -> str | None:
    """`23.16.2` -> `231602`, the rule `scripts/build_macos_app_bundle.bundle_version_strings` applies; None if unparsable."""
    match = _VERSION_RE.fullmatch(version)
    return str(int(match[1]) * 10000 + int(match[2]) * 100 + int(match[3])) if match else None


def _read_single_link_file(ws: Path, rel: str) -> bytes | None:
    """Bytes of `ws/rel` when no folder on the way is a symlink and the file is regular with one link, else None.

    The file is opened with O_NOFOLLOW and checked through the open descriptor, so it cannot be swapped between the check
    and the read. O_NONBLOCK keeps a planted FIFO from blocking the open; the descriptor check then refuses it.
    """
    folder, is_junc = ws, getattr(os.path, "isjunction", lambda _p: False)
    for part in Path(rel).parts[:-1]:
        if os.path.islink(folder := folder / part) or is_junc(folder): return None
    if os.path.islink(target := ws / rel) or is_junc(target): return None
    try:
        fd = os.open(target, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0))
    except OSError:
        return None
    with os.fdopen(fd, "rb") as handle:
        meta = os.fstat(handle.fileno())
        return handle.read() if stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 else None


def _parse(kind: str, raw: bytes) -> Any:
    if kind == "json":
        return json.loads(raw.decode("utf-8"))
    if kind == "toml":
        return tomllib.loads(raw.decode("utf-8"))
    if kind == "plist":
        return plistlib.loads(raw)
    return raw.decode("utf-8")


def _surface_specs(ws: Path, tokens: dict[str, Any]) -> list[tuple[str, str, Callable[[Any], bool], str]]:
    # The same keys and defaults `brand_sync` reads, so the core and extended checks always compare one version.
    brand, slug = str(tokens.get("codename") or "CompliAhead"), str(tokens.get("slug") or "compliahead")
    version, studio = str(tokens.get("version") or "23.16.2"), f"{brand} Studio"
    studio_id = str(tokens.get("bundle_identifier") or f"org.{slug}.studio")
    build = _build_number(version)  # None never equals a parsed value, so an unparsable version fails closed

    def tauri_inner(d: Any) -> bool:
        outer = _read_single_link_file(ws, "apps/desktop_shell/tauri.conf.json")
        return (outer is not None and d.get("productName") == brand and d.get("version") == version
                and d.get("identifier") == studio_id and _key_paths(d) == _key_paths(json.loads(outer.decode("utf-8"))))

    def plist(display_name: str | None) -> Callable[[Any], bool]:
        return lambda d: (d.get("CFBundleShortVersionString") == version and d.get("CFBundleVersion") == build
                          and (display_name is None or d.get("CFBundleDisplayName") == display_name))

    def project_yml(t: str) -> bool:
        # Exactly the two targets' ids and checked plists, and one MARKETING_VERSION per target equal to the tokens' version.
        # (GENERATE_INFOPLIST_FILE is NO, so the plists' literal versions are what ships; MARKETING_VERSION mirrors them.)
        values = {k: sorted(_all_values(rf"\b{k}\b", rf"[ \t]*{k}:[ \t]*([\"']?[\w./-]+[\"']?)[ \t]*", t) or [])
                  for k in ("PRODUCT_BUNDLE_IDENTIFIER", "INFOPLIST_FILE", "MARKETING_VERSION")}
        return values == {"PRODUCT_BUNDLE_IDENTIFIER": [f"org.{slug}.mobile", f"org.{slug}.mobile.watchkitapp"],
                          "INFOPLIST_FILE": ["../watchos/Info.plist", "Info.plist"], "MARKETING_VERSION": [version] * 2}

    def gradle(t: str) -> bool:
        # `\w*` also names `applicationIdSuffix` / `versionNameSuffix`, which change the shipped value, so they are refused.
        return (_only_value(r"\bapplicationId\w*", r"[ \t]*applicationId = (\"[\w.]+\")[ \t]*", t) == f"org.{slug}.watch"
                and _only_value(r"\bversionName\w*", r"[ \t]*versionName = (\"[\w.-]+\")[ \t]*", t) == version
                and _only_value(r"\bversionCode\w*", r"[ \t]*versionCode = (\d+)[ \t]*", t) == build)

    def homebrew(t: str) -> bool:
        # `version` also appears inside `#{version}`, so cask stanzas count where they start a line, and a `;` (a second stanza
        # on one line) or a `=begin` block is refused. `url :url` in a livecheck block is not a download url.
        lines = [ln for ln in t.splitlines() if not ln.lstrip().startswith("#")]
        url = _only_value(r"^\s*url\s+[\"']", r"[ \t]*url (\"[^\"\s]+\")(?:,[ \t]*(?:verified: \"[^\"]+\")?)?[ \t]*", t) or ""
        return (not any(";" in ln or ln.startswith("=begin") for ln in lines)
                and _only_value(r"^\s*cask\b", r"cask (\"[\w-]+\") do[ \t]*", t) == f"{slug}-studio"
                and _only_value(r"^\s*version\b", r"[ \t]*version (\"[\w.-]+\")[ \t]*", t) == version
                and url.startswith("https://") and ("#{version}" in url or f"/v{version}/" in url)
                and studio in (_all_values(r"^\s*name\b", r"[ \t]*name (\"[^\"]+\")[ \t]*", t) or []))

    def winget(manifest_type: str, **extra: str) -> Callable[[Any], bool]:
        want = {"PackageIdentifier": f"{brand}.Studio", "PackageVersion": version, "ManifestType": manifest_type, **extra}

        def check(t: str) -> bool:
            # Top-level keys start at column 0 (after any `"`, `'`, `{` or `?`); an indented `PackageIdentifier` under
            # `Dependencies` is nested and not this package's. Every InstallerUrl, at any depth, must be https and this version.
            urls = _all_values(r"\bInstallerUrl\b", r"[ \t]*(?:-[ \t]+)?InstallerUrl:[ \t]*(\S+)[ \t]*", t) or []
            installer_ok = bool(urls) and all(u.startswith("https://") and f"/v{version}/" in u for u in urls)
            return (all(_only_value(rf"^[\"'{{?]*{k}\b", rf"{k}:[ \t]*(\S.*?)[ \t]*", t) == v for k, v in want.items())
                    and (manifest_type != "installer" or installer_ok))
        return check

    return [
        ("apps/desktop_shell/src-tauri/tauri.conf.json", "json", tauri_inner, "tauri_src_conf_mismatch"),
        ("apps/desktop_shell/src-tauri/Cargo.toml", "toml",
         lambda d: (d.get("package") or {}).get("version") == version, "cargo_package_version_mismatch"),
        ("apps/verification/ios_companion/Info.plist", "plist", plist(brand), "ios_plist_mismatch"),
        ("apps/verification/ios_companion/project.yml", "text", project_yml, "xcodegen_spec_mismatch"),
        ("apps/verification/watchos/Info.plist", "plist", plist(None), "watchos_plist_mismatch"),
        ("apps/verification/wearos/build.gradle.kts", "text", gradle, "wearos_gradle_mismatch"),
        ("platforms/homebrew/compliahead-studio.rb", "text", homebrew, "homebrew_cask_mismatch"),
        ("platforms/winget/CompliAhead.Studio.yaml", "yaml", winget("version"), "winget_version_mismatch"),
        ("platforms/winget/CompliAhead.Studio.installer.yaml", "yaml", winget("installer"), "winget_installer_mismatch"),
        ("platforms/winget/CompliAhead.Studio.locale.en-US.yaml", "yaml", winget("defaultLocale", PackageName=studio), "winget_locale_mismatch"),
        ("platforms/mcp_registry/registry_submission.server.json", "json",
         lambda d: d.get("version") == version and all(p.get("version") == version for p in d.get("packages") or []),
         "mcp_registry_submission_mismatch"),
        ("platforms/cursor_plugin/deeplink.json", "json",
         lambda d: d.get("name") == slug and d.get("version") == version, "cursor_deeplink_mismatch"),
    ]


def verify_extended_brand_surfaces(workspace_root: Path, tokens: dict[str, Any]) -> dict[str, Any]:
    """Check the 12 extended surfaces; returns `extended_checked_count`, `extended_checked_surfaces`, `extended_mismatches`."""
    ws = Path(workspace_root)
    specs = _surface_specs(ws, tokens)
    full_workspace = any(os.path.lexists(ws / rel) for rel, *_ in specs)
    checked: list[str] = []
    mismatches: list[str] = []
    for rel, kind, predicate, desc in specs if full_workspace else []:
        checked.append(rel)
        if not os.path.lexists(ws / rel):
            mismatches.append(f"{rel}:MISSING")
            continue
        raw = _read_single_link_file(ws, rel)
        if raw is None:
            mismatches.append(f"{rel}:SYMLINK_HARDLINK_OR_IRREGULAR")
            continue
        try:
            aligned = bool(predicate(_parse(kind, raw)))
        except (OSError, ValueError, AttributeError, TypeError, ExpatError, RecursionError):
            mismatches.append(f"{rel}:INVALID_{kind.upper()}")
            continue
        if not aligned:
            mismatches.append(f"{rel}:{desc}")
    return {
        "extended_checked_count": len(checked),
        "extended_checked_surfaces": checked,
        "extended_mismatches": mismatches,
        "extended_full_workspace": full_workspace,
    }
