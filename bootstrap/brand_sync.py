#!/usr/bin/env python3
"""
CompliAhead Single-File Brand Token Synchronization & Dry-Run Rebrand Verifier (`bootstrap/brand_sync.py`).

Enables evaluating future candidate brand names via Class 9/42 IPA phonetics (`--dry-run`)
and verifying cross-surface alignment with `governance/brand_tokens.json` (`--check`).
"""

from __future__ import annotations

import json, os, re, sys, unicodedata
from pathlib import Path
from typing import Any

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bootstrap.brand_extended_surfaces import verify_extended_brand_surfaces  # noqa: E402
from bootstrap.brand_loader import load_brand_tokens  # noqa: E402
from shields.brand_clearance import detect_confusable_homoglyphs, evaluate_brand_trademark_clearance  # noqa: E402

inferred_anger_or_yelling: bool = False
_BAD_CATS: frozenset[str] = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
_DISPLAY_RE: re.Pattern[str] = re.compile(r"^[A-Za-z][A-Za-z0-9 _-]{1,39}$")
_SLUG_STRIP_RE: re.Pattern[str] = re.compile(r"[^a-z0-9]+")


def _validate_candidate_display_name(candidate: str) -> str:
    if not isinstance(candidate, str):
        raise ValueError("CANDIDATE_NAME_STRING_REQUIRED")
    if any(unicodedata.category(ch) in _BAD_CATS for ch in candidate):
        raise ValueError("CANDIDATE_NAME_CONTAINS_CONTROL_OR_BIDI_CHAR")
    cleaned = candidate.strip()
    if not (2 <= len(cleaned) <= 40):
        raise ValueError("CANDIDATE_NAME_LENGTH_MUST_BE_2_TO_40")
    if ".." in cleaned or not _DISPLAY_RE.fullmatch(cleaned):
        raise ValueError("CANDIDATE_NAME_INVALID_CHARACTERS")
    return cleaned


def derive_brand_token_preview(candidate_display_name: str) -> dict[str, Any]:
    """Derive complete cross-platform brand tokens for a candidate name and run Gate-0 IPA trademark clearance."""
    display = _validate_candidate_display_name(candidate_display_name)
    slug = _SLUG_STRIP_RE.sub("", display.lower())
    if len(slug) < 2 or not slug[0].isalpha():
        raise ValueError("CANDIDATE_SLUG_MUST_START_WITH_ASCII_LETTER")
    homoglyph = detect_confusable_homoglyphs(display)
    clearance = evaluate_brand_trademark_clearance({"package.json": json.dumps({"name": display})})
    cleared = bool(clearance.get("cleared", False)) and not bool(homoglyph.get("is_confusable_homoglyph", False)) and slug != "nomos"
    derived_tokens = {
        "codename": display,
        "display_name": display,
        "slug": slug,
        "version": "23.16.2",
        "cli_primary": slug,
        "cli_binary": slug,
        "cli_legacy_alias": "nomos",
        "legacy_cli_binary": "nomos",
        "data_dir_primary": f".{slug}_data",
        "data_dir": f".{slug}_data",
        "data_dir_legacy_fallback": ".nomos42_data",
        "legacy_data_dir": ".nomos42_data",
        "bundle_id": f"org.{slug}.verifier",
        "bundle_identifier": f"org.{slug}.studio",
        "verifier_bundle_identifier": f"org.{slug}.verifier",
        "firefox_gecko_id": f"extension@{slug}.org",
        "mcp_ui_resource_uri": f"ui://{slug}/compliance-studio",
        "deep_link_scheme": slug,
        "url_scheme": slug,
        "chrome_extension_title": f"{display}: AI Compliance Check"[:45],
    }
    return {
        "candidate_name": display,
        "trademark_cleared": cleared,
        "trademark_report": clearance,
        "derived_brand_tokens": derived_tokens,
        "ready_for_single_file_cutover": cleared,
    }


def verify_brand_surface_alignment(workspace_root: Path | None = None) -> dict[str, Any]:
    """Verify all distribution and discovery manifests align with `governance/brand_tokens.json`."""
    ws = Path(workspace_root or ROOT).resolve()
    tokens = load_brand_tokens(ws)
    codename = str(tokens.get("codename") or "CompliAhead")
    slug = str(tokens.get("slug") or "compliahead")
    version = str(tokens.get("version") or "23.16.2")

    checked: list[str] = []
    mismatches: list[str] = []

    def _check_json(rel_path: str, predicate: Any, desc: str) -> None:
        fp = ws / rel_path
        checked.append(rel_path)
        if not fp.is_file() or fp.is_symlink():
            mismatches.append(f"{rel_path}:MISSING_OR_SYMLINK")
            return
        try:
            data = json.loads(fp.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            mismatches.append(f"{rel_path}:INVALID_JSON")
            return
        if not predicate(data):
            mismatches.append(f"{rel_path}:{desc}")

    _check_json("manifest.json", lambda d: d.get("name") == slug and d.get("version") == version, "root_mcpb_mismatch")
    _check_json(
        "gemini-extension.json",
        lambda d: d.get("name") == slug and d.get("version") == version and slug in (d.get("mcpServers") or {}),
        "gemini_ext_mismatch",
    )
    _check_json(
        "apps/desktop_shell/tauri.conf.json",
        lambda d: str(d.get("productName", "")).startswith(codename)
        and d.get("version") == version
        and d.get("identifier") == str(tokens.get("bundle_identifier") or f"org.{slug}.studio"),
        "tauri_conf_mismatch",
    )
    _check_json(
        "platforms/browser_extension/manifest.chrome.json",
        lambda d: str(d.get("name", "")).startswith(codename) and d.get("version") == version,
        "chrome_mv3_mismatch",
    )
    _check_json(
        "platforms/browser_extension/manifest.firefox.json",
        lambda d: str(d.get("name", "")).startswith(codename)
        and d.get("version") == version
        and d.get("browser_specific_settings", {}).get("gecko", {}).get("id") == f"extension@{slug}.org",
        "firefox_gecko_mismatch",
    )
    _check_json(
        "platforms/browser_extension/manifest.json",
        lambda d: str(d.get("name", "")).startswith(codename) and d.get("version") == version,
        "default_mv3_mismatch",
    )
    _check_json(
        "platforms/vscode_extension/package.json",
        lambda d: codename in str(d.get("displayName", ""))
        and d.get("version") == version
        and d.get("publisher") == slug
        and str(d.get("name", "")).startswith(slug),
        "vscode_pkg_mismatch",
    )
    _check_json(
        "platforms/raycast_extension/package.json",
        lambda d: d.get("name") == slug and d.get("title") == codename,
        "raycast_pkg_mismatch",
    )
    _check_json(
        "platforms/mcp_registry/server.json",
        lambda d: slug in str(d.get("name", "")).lower(),
        "mcp_registry_mismatch",
    )
    _check_json(
        "platforms/claude_marketplace/marketplace.json",
        lambda d: any(p.get("name") == slug and p.get("version") == version for p in (d.get("plugins") or [])),
        "claude_marketplace_mismatch",
    )
    _check_json(
        "platforms/agent_ecosystems/chatgpt_app_manifest.json",
        lambda d: codename in str(d.get("name_for_human", "")),
        "chatgpt_manifest_mismatch",
    )
    _check_json(
        "platforms/agent_ecosystems/claude_connector_manifest.json",
        lambda d: codename in str(d.get("name", "")),
        "claude_manifest_mismatch",
    )
    _check_json(
        "platforms/codex_plugin/plugin.json",
        lambda d: d.get("name") == f"{slug}-autopilot"
        and d.get("version") == version
        and codename in str(d.get("extensions", {}).get("com.openai", {}).get("interface", {}).get("displayName", "")),
        "openai_plugin_root_mismatch",
    )
    _check_json(
        "platforms/codex_plugin/.codex-plugin/plugin.json",
        lambda d: d.get("name") == f"{slug}-autopilot" and d.get("version") == version,
        "codex_legacy_plugin_mismatch",
    )
    _check_json(
        "platforms/codex_plugin/mcp.json",
        lambda d: f"{slug}-autopilot" in (d.get("mcpServers") or {}),
        "openai_plugin_mcp_mismatch",
    )
    _check_json(
        "platforms/codex_plugin/.app.json",
        lambda d: slug in str((d.get("apps") or {}).get("compliance-studio", {}).get("id", "")),
        "openai_plugin_app_mismatch",
    )
    _check_json(
        "platforms/codex_plugin/marketplace.json",
        lambda d: any(
            p.get("name") == f"{slug}-autopilot" and p.get("policy", {}).get("authentication") == "ON_INSTALL"
            for p in (d.get("plugins") or [])
        ),
        "openai_plugin_marketplace_mismatch",
    )
    for rel_path, desc in (
        ("platforms/grok_plugin/plugin.json", "grok_plugin_mismatch"),
        ("platforms/cursor_plugin/.cursor-plugin/plugin.json", "cursor_plugin_mismatch"),
    ):
        _check_json(
            rel_path,
            lambda d: d.get("name") == slug
            and d.get("version") == version
            and codename in str(d.get("displayName", ""))
            and d.get("mcpServers") == "./.mcp.json",
            desc,
        )

    # One surface: the root manifest must match the brand and equal its `.windsurf-plugin/` copy byte-for-byte.
    ws_copy = ws / "platforms/windsurf_plugin/.windsurf-plugin/plugin.json"
    _check_json(
        "platforms/windsurf_plugin/plugin.json",
        lambda d: d.get("name") == slug and d.get("version") == version and codename in str(d.get("displayName", ""))
        and d.get("mcpServers") == "./.mcp.json" and ws_copy.is_file() and not ws_copy.is_symlink()
        and ws_copy.read_bytes() == (ws / "platforms/windsurf_plugin/plugin.json").read_bytes(),
        "windsurf_plugin_mismatch",
    )

    pyproj = ws / "pyproject.toml"
    checked.append("pyproject.toml")
    if not pyproj.is_file() or pyproj.is_symlink():
        mismatches.append("pyproject.toml:MISSING_OR_SYMLINK")
    else:
        pyproj_txt = pyproj.read_text(encoding="utf-8")
        if f'name = "{slug}"' not in pyproj_txt or f'version = "{version}"' not in pyproj_txt:
            mismatches.append("pyproject.toml:package_or_version_mismatch")
    mismatches.extend((ext := verify_extended_brand_surfaces(ws, tokens))["extended_mismatches"])

    return {
        "aligned": len(mismatches) == 0,
        "active_codename": codename,
        "active_slug": slug,
        "active_version": version,
        "checked_count": len(checked),
        "checked_surfaces": checked,
        "mismatches": mismatches,
        **ext,
    }


def cli_run_brand_sync(argv: list[str] | None = None) -> int:
    """CLI handler for `./compliahead brand-sync [--check] [--dry-run <CandidateName>]`."""
    os.umask(0o077)
    args = list(sys.argv[1:] if argv is None else argv)
    ws = ROOT
    dry_candidate: str | None = None
    idx = 0
    while idx < len(args):
        if args[idx] == "--check":
            idx += 1
        elif args[idx] == "--dry-run" and idx + 1 < len(args):
            dry_candidate, idx = args[idx + 1], idx + 2
        elif args[idx] == "--workspace" and idx + 1 < len(args):
            ws, idx = Path(args[idx + 1]).resolve(), idx + 2
        else:
            sys.stdout.write(json.dumps({"error": f"UNKNOWN_ARGUMENT:{args[idx]}"}, sort_keys=True) + "\n")
            return 2

    try:
        if dry_candidate is not None:
            preview = derive_brand_token_preview(dry_candidate)
            sys.stdout.write(json.dumps(preview, indent=2, sort_keys=True) + "\n")
            return 0 if preview["trademark_cleared"] else 2
        alignment = verify_brand_surface_alignment(ws)
        sys.stdout.write(json.dumps(alignment, indent=2, sort_keys=True) + "\n")
        return 0 if alignment["aligned"] else 2
    except ValueError as exc:
        sys.stdout.write(json.dumps({"error": str(exc)}, sort_keys=True) + "\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(cli_run_brand_sync())
