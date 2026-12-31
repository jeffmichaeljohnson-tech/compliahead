#!/usr/bin/env python3
"""
CompliAhead Browser MV3, VS Code `.vsix`, Raycast (dev + Store), OpenAI, xAI Grok Build, Cursor and Windsurf Plugin Archive Builder
(`scripts/build_extension_archives.py`).
Deterministic, regular-file-only extension packager dynamically bound to `governance/brand_tokens.json`.
"""

from __future__ import annotations

import base64, hashlib, html, json, os, re, stat, sys, urllib.parse, zipfile
from pathlib import Path
from typing import Any

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bootstrap.brand_loader import load_brand_tokens  # noqa: E402
from scripts.build_mcpb_bundle import atomic_archive_path, collect_clean_runtime_files  # noqa: E402

inferred_anger_or_yelling: bool = False

REPRO_ZIP_DT: tuple[int, int, int, int, int, int] = (2026, 1, 1, 0, 0, 0)
_OPC_MIME_BY_EXT: dict[str, str] = {
    "json": "application/json", "js": "application/javascript", "html": "text/html", "css": "text/css",
    "png": "image/png", "md": "text/markdown", "txt": "text/plain", "svg": "image/svg+xml", "vsixmanifest": "text/xml",
}


def write_repro_zip_entry(zf: zipfile.ZipFile, arcname: str, payload: bytes, *, mode: int = 0o644) -> None:
    zi = zipfile.ZipInfo(filename=arcname, date_time=REPRO_ZIP_DT)
    zi.create_system = 3  # Canonical Unix mode bits on every build host.
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.external_attr = (mode & 0o777) << 16
    zf.writestr(zi, payload)


def _brand_slug_ver_display(workspace_root: Path) -> tuple[str, str, str]:
    tokens = load_brand_tokens(workspace_root)
    slug = str(tokens.get("slug") or "compliahead").strip().lower()
    version = str(tokens.get("version") or "23.16.2").strip()
    display_name = str(tokens.get("display_name") or "CompliAhead — AI Compliance Check & Publish Gate").strip()
    return slug, version, display_name


VSIX_ASSETS: tuple[tuple[str, str], ...] = (
    ("Microsoft.VisualStudio.Code.Manifest", "package.json"), ("Microsoft.VisualStudio.Services.Icons.Default", ""),
    ("Microsoft.VisualStudio.Services.Content.Details", "README.md"), ("Microsoft.VisualStudio.Services.Content.Changelog", "CHANGELOG.md"),
    ("Microsoft.VisualStudio.Services.Content.License", "LICENSE"),
)
MV3_SCRIPT_AND_PAGE_RELS = ("service_worker.js", "content_mse_canvas_hook.js", "page_mse_canvas_interceptor.js", "popup.html", "popup.css", "popup.js")
OPC_CONTENT_TYPES_NS = "http" + "://schemas.openxmlformats.org/package/2006/content-types"
VSIX_MANIFEST_NS = "http" + "://schemas.microsoft.com/developer/vsx-schema/2011"


def mv3_manifest_icon_rels(manifest: dict[str, Any]) -> list[str]:
    """Every icon path named by `icons` and `action.default_icon`, so the archive ships exactly what the manifest uses."""
    action = manifest.get("action") if isinstance(manifest.get("action"), dict) else {}
    maps = (manifest.get("icons"), action.get("default_icon"))
    return sorted({str(rel) for icon_map in maps if isinstance(icon_map, dict) for rel in icon_map.values()})


def _clean_rel_map(workspace_root: Path, rel_dir: str) -> dict[str, Path]:
    base = workspace_root / rel_dir
    return {fp.relative_to(base).as_posix(): fp for fp in collect_clean_runtime_files(workspace_root, (rel_dir,))}


def _write_root_legal_notices(zf: zipfile.ZipFile, workspace_root: Path, prefix: str = "", skip: set[str] | None = None) -> None:
    for name in ("LICENSE", "THIRD_PARTY_NOTICES.md"):
        if skip is not None and name in skip:
            continue
        p = workspace_root / name
        if os.path.lexists(p):
            if p.is_symlink():
                raise PermissionError(f"Refusing to bundle symlink: {p}")
            if stat.S_ISREG(p.lstat().st_mode):
                write_repro_zip_entry(zf, f"{prefix}{name}", p.read_bytes())


def build_browser_mv3_archives(workspace_root: Path, dist_dir: Path) -> dict[str, Any]:
    """Build deterministic Chrome Web Store and Firefox AMO MV3 `.zip` bundles."""
    slug, version, _ = _brand_slug_ver_display(workspace_root)
    by_rel = _clean_rel_map(workspace_root, "platforms/browser_extension")
    out: dict[str, Any] = {}
    for target, manifest_file in (("chrome", "manifest.chrome.json"), ("firefox", "manifest.firefox.json")):
        if manifest_file not in by_rel:
            raise FileNotFoundError(f"Missing MV3 manifest: {manifest_file}")
        icon_rels = mv3_manifest_icon_rels(json.loads(by_rel[manifest_file].read_text(encoding="utf-8")))
        if missing := [rel for rel in icon_rels if rel not in by_rel]:
            raise FileNotFoundError(f"MV3 manifest {manifest_file} names missing icon: {missing[0]}")
        zip_path = dist_dir / f"{slug}-{target}-mv3-{version}.zip"
        with atomic_archive_path(zip_path) as tmp_zip, zipfile.ZipFile(tmp_zip, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            write_repro_zip_entry(zf, "manifest.json", by_rel[manifest_file].read_bytes())
            for rel_name in (*MV3_SCRIPT_AND_PAGE_RELS, *icon_rels):
                if rel_name in by_rel:
                    write_repro_zip_entry(zf, rel_name, by_rel[rel_name].read_bytes())
            _write_root_legal_notices(zf, workspace_root)
        out[f"{target}_zip_path"] = str(zip_path)
        out[f"{target}_zip_sha256"] = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    return out


def build_vsix(workspace_root: Path, dist_dir: Path, *, marketplace: bool = False) -> Path:
    """Keep the Microsoft Marketplace identity distinct from the Open VSX extension."""
    slug, version, display_name = _brand_slug_ver_display(workspace_root)
    vs_root = workspace_root / "platforms" / "vscode_extension"
    vs_files = collect_clean_runtime_files(workspace_root, ("platforms/vscode_extension",))
    exts = {"vsixmanifest"} | {fp.suffix.lstrip(".").lower() for fp in vs_files if fp.suffix}
    defaults_xml = "".join(
        f'<Default Extension="{html.escape(ext, quote=True)}" ContentType="{_OPC_MIME_BY_EXT.get(ext, "application/octet-stream")}"/>'
        for ext in sorted(exts)
    )
    overrides_xml = "".join(
        f'<Override PartName="/extension/{html.escape(fp.relative_to(vs_root).as_posix(), quote=True)}" ContentType="text/plain"/>'
        for fp in vs_files if not fp.suffix
    )
    content_types_xml = f'<?xml version="1.0" encoding="utf-8"?><Types xmlns="{OPC_CONTENT_TYPES_NS}">{defaults_xml}{overrides_xml}</Types>'.encode("utf-8")
    esc_pkg, esc_ver, esc_disp = html.escape(slug, quote=True), html.escape(version, quote=True), html.escape(display_name, quote=False)
    vs_rels = {fp.relative_to(vs_root).as_posix() for fp in vs_files}
    vs_pkg = json.loads((vs_root / "package.json").read_text(encoding="utf-8"))
    identity = f"{slug}-governance-extension"
    if vs_pkg.get("name") != identity or vs_pkg.get("version") != version or vs_pkg.get("publisher") != slug:
        raise ValueError("VS Code package identity mismatch")
    if marketplace:
        identity = slug
        vs_pkg["name"] = identity
        esc_disp = html.escape(vs_pkg["displayName"], quote=False)
    icon_rel = str(vs_pkg.get("icon") or "")
    banner = vs_pkg.get("galleryBanner") if isinstance(vs_pkg.get("galleryBanner"), dict) else {}
    props_xml = "".join(
        f'<Property Id="Microsoft.VisualStudio.Services.Branding.{key.capitalize()}" Value="{html.escape(str(banner[key]), quote=True)}"/>'
        for key in ("color", "theme") if banner.get(key)
    )
    meta_extra = (
        (f"<Properties>{props_xml}</Properties>" if props_xml else "")
        + ("<License>extension/LICENSE</License>" if "LICENSE" in vs_rels else "")
        + (f"<Icon>extension/{html.escape(icon_rel, quote=False)}</Icon>" if icon_rel in vs_rels else "")
    )
    assets_xml = "".join(
        f'<Asset Type="{asset_type}" Path="extension/{html.escape(rel, quote=True)}"'
        + ("" if asset_type.endswith("Code.Manifest") else ' Addressable="true"') + "/>"
        for asset_type, rel in ((t, r or icon_rel) for t, r in VSIX_ASSETS) if rel in vs_rels
    )
    vsix_manifest_xml = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<PackageManifest Version="2.0.0" xmlns="{VSIX_MANIFEST_NS}">'
        f'<Metadata><Identity Language="en-US" Id="{html.escape(identity, quote=True)}" Version="{esc_ver}" Publisher="{esc_pkg}"/>'
        f"<DisplayName>{esc_disp}</DisplayName>"
        f"<Description>Real-time ISO 42001, EU AI Act, GDPR, NIST AI RMF &amp; C2PA diagnostics and publish gate.</Description>"
        f'{meta_extra}</Metadata><Installation><InstallationTarget Id="Microsoft.VisualStudio.Code"/></Installation>'
        f"<Assets>{assets_xml}</Assets></PackageManifest>"
    ).encode("utf-8")
    channel = "vscode-marketplace" if marketplace else "vscode"
    vsix_path = dist_dir / f"{slug}-{channel}-{version}.vsix"
    with atomic_archive_path(vsix_path) as tmp_vsix, zipfile.ZipFile(tmp_vsix, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        write_repro_zip_entry(zf, "[Content_Types].xml", content_types_xml)
        write_repro_zip_entry(zf, "extension.vsixmanifest", vsix_manifest_xml)
        for fp in vs_files:
            rel = fp.relative_to(vs_root).as_posix()
            data = fp.read_bytes()
            if marketplace and rel == "package.json":
                data = (json.dumps(vs_pkg, indent=2) + "\n").encode()
            write_repro_zip_entry(zf, f"extension/{rel}", data)
        _write_root_legal_notices(zf, workspace_root, prefix="extension/", skip=vs_rels)

    return vsix_path


def build_ide_and_raycast_archives(workspace_root: Path, dist_dir: Path) -> dict[str, Any]:
    slug, version, _ = _brand_slug_ver_display(workspace_root)
    vsix_path = build_vsix(workspace_root, dist_dir)
    rc_map = _clean_rel_map(workspace_root, "platforms/raycast_extension")
    if "LICENSE" not in rc_map:
        raise FileNotFoundError("Missing Raycast MIT LICENSE: platforms/raycast_extension/LICENSE")
    rc_zip_path = dist_dir / f"{slug}-raycast-{version}.zip"
    with atomic_archive_path(rc_zip_path) as tmp_rc, zipfile.ZipFile(tmp_rc, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel, fp in sorted(rc_map.items()):
            write_repro_zip_entry(zf, rel, fp.read_bytes())
        _write_root_legal_notices(zf, workspace_root, skip=set(rc_map))
    return {
        "vscode_vsix_path": str(vsix_path), "vscode_vsix_sha256": hashlib.sha256(vsix_path.read_bytes()).hexdigest(),
        "raycast_zip_path": str(rc_zip_path), "raycast_zip_sha256": hashlib.sha256(rc_zip_path.read_bytes()).hexdigest(),
    }


def build_openai_plugin_archive(workspace_root: Path, dist_dir: Path) -> dict[str, Any]:
    """Build deterministic OpenAI Agent Plugins 1.0 `.zip` bundle (`plugin.json` at root)."""
    required = (
        "plugin.json", "mcp.json", ".app.json", "hooks/hooks.json", "marketplace.json",
        "assets/logo.png", "assets/icon-composer.png", "assets/icon-composer-dark.png",
        "scripts/run_mcp_bridge.py", "scripts/hook_runner.py", "skills/activate-24x7-autopilot/SKILL.md",
    )
    return _build_plugin_dir_archive(workspace_root, dist_dir, "platforms/codex_plugin", "openai", required, keep_init=True)


CURSOR_DEEPLINK_PREFIX = "cursor://anysphere.cursor-deeplink/mcp/install"
RAYCAST_ENTRY_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
RAYCAST_DEFAULT_EXPORT_RE = re.compile(r"module\.exports\s*=\s*\{[^}]*\bdefault\s*:", re.DOTALL)
RAYCAST_STORE_STATIC_RELS: tuple[str, ...] = (
    "package.json", "tsconfig.json", "raycast-env.d.ts", "README.md", "CHANGELOG.md", "LICENSE", "icon.png", "assets/icon.png", "assets/command-icon.png",
)


def _check_cursor_server_name(server_name: str) -> str:
    if not server_name or not server_name.replace("-", "").replace("_", "").isalnum() or not server_name.isascii():
        raise ValueError("CURSOR_DEEPLINK_INVALID_SERVER_NAME")
    return server_name


def cursor_mcp_install_deeplink(server_name: str, server_config: dict[str, Any]) -> str:
    """Deterministic `cursor://` MCP install URI: `config` is base64 of canonical (sorted, compact) JSON, percent-encoded."""
    _check_cursor_server_name(server_name)
    canonical = json.dumps(server_config, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    b64 = base64.b64encode(canonical.encode("utf-8")).decode("ascii")
    return f"{CURSOR_DEEPLINK_PREFIX}?{urllib.parse.urlencode({'name': server_name, 'config': b64}, quote_via=urllib.parse.quote)}"


def decode_cursor_mcp_install_deeplink(uri: str) -> tuple[str, dict[str, Any]]:
    """Inverse of `cursor_mcp_install_deeplink`; raises `ValueError` on any other scheme or shape."""
    parsed = urllib.parse.urlsplit(uri)
    if f"{parsed.scheme}://{parsed.netloc}{parsed.path}" != CURSOR_DEEPLINK_PREFIX or parsed.fragment:
        raise ValueError("CURSOR_DEEPLINK_PREFIX_MISMATCH")
    params = urllib.parse.parse_qs(parsed.query, strict_parsing=True)
    if sorted(params) != ["config", "name"] or any(len(v) != 1 for v in params.values()):
        raise ValueError("CURSOR_DEEPLINK_QUERY_MISMATCH")
    config = json.loads(base64.b64decode(params["config"][0], validate=True).decode("utf-8"))
    if not isinstance(config, dict):
        raise ValueError("CURSOR_DEEPLINK_CONFIG_NOT_OBJECT")
    return _check_cursor_server_name(params["name"][0]), config


def _raycast_tsx_shim(rel_js: str) -> bytes:
    """A typed Store entry point that re-exports the default of the reviewed CommonJS module, kept byte-identical under `src/js/`."""
    depth = rel_js.count("/") - 1
    target = ("../" * depth if depth else "./") + "js/" + rel_js.removeprefix("src/")
    return (
        "// Generated by scripts/build_extension_archives.py: Raycast Store entry point.\n"
        f"// Delegates to the reviewed CommonJS module {rel_js} (bundled unchanged as src/js/).\n"
        f'import commandModule from "{target}";\n\nexport default commandModule.default;\n'
    ).encode("utf-8")


def build_raycast_store_submission_bundle(workspace_root: Path, dist_dir: Path) -> dict[str, Any]:
    """Build a deterministic Raycast Store submission `.zip`: TypeScript `.tsx` entry points over the unchanged `src/**/*.js`."""
    slug, version, _ = _brand_slug_ver_display(workspace_root)
    by_rel = _clean_rel_map(workspace_root, "platforms/raycast_extension")
    for req in ("package.json", "tsconfig.json", "raycast-env.d.ts", "README.md", "CHANGELOG.md", "LICENSE", "assets/icon.png"):
        if req not in by_rel:
            raise FileNotFoundError(f"Missing Raycast Store file: {req}")
    pkg = json.loads(by_rel["package.json"].read_text(encoding="utf-8"))
    names = [("src/", c.get("name")) for c in pkg.get("commands") or []] + [("src/tools/", t.get("name")) for t in pkg.get("tools") or []]
    bad_names = [n for _, n in names if not isinstance(n, str) or not RAYCAST_ENTRY_NAME_RE.fullmatch(n)]
    if bad_names or not names:
        raise ValueError(f"RAYCAST_ENTRY_NAME_INVALID:{bad_names[:1]}")
    entries = [f"{prefix}{name}.js" for prefix, name in names]
    if len(set(entries)) != len(entries):
        raise ValueError("RAYCAST_ENTRY_NAME_DUPLICATE")
    for entry in entries:
        if entry not in by_rel:
            raise FileNotFoundError(f"Missing Raycast command module: {entry}")
        if not RAYCAST_DEFAULT_EXPORT_RE.search(by_rel[entry].read_text(encoding="utf-8")):
            raise ValueError(f"RAYCAST_MODULE_HAS_NO_DEFAULT_EXPORT:{entry}")
    zip_path = dist_dir / f"{slug}-raycast-store-{version}.zip"
    tsx_entries: list[str] = []
    with atomic_archive_path(zip_path) as tmp_zip, zipfile.ZipFile(tmp_zip, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel in RAYCAST_STORE_STATIC_RELS:
            if rel in by_rel:
                write_repro_zip_entry(zf, rel, by_rel[rel].read_bytes())
        for rel in sorted(r for r in by_rel if r.startswith("src/") and r.endswith(".js")):
            write_repro_zip_entry(zf, "src/js/" + rel.removeprefix("src/"), by_rel[rel].read_bytes())
        for rel in sorted(entries):
            tsx_rel = rel[: -len(".js")] + ".tsx"
            write_repro_zip_entry(zf, tsx_rel, _raycast_tsx_shim(rel))
            tsx_entries.append(tsx_rel)
        _write_root_legal_notices(zf, workspace_root, skip=set(RAYCAST_STORE_STATIC_RELS) & set(by_rel))
    return {"raycast_store_zip_path": str(zip_path), "raycast_store_zip_sha256": hashlib.sha256(zip_path.read_bytes()).hexdigest(), "tsx_entry_points": tsx_entries}


def _build_plugin_dir_archive(workspace_root: Path, dist_dir: Path, rel_dir: str, label: str, required: tuple[str, ...], *, keep_init: bool = False) -> dict[str, Any]:
    slug, version, _ = _brand_slug_ver_display(workspace_root)
    by_rel = _clean_rel_map(workspace_root, rel_dir)
    if not keep_init:
        by_rel.pop("__init__.py", None)
    for req in required:
        if req not in by_rel:
            raise FileNotFoundError(f"Missing {'OpenAI' if label == 'openai' else label} plugin file: {req}")
    zip_path = dist_dir / f"{slug}-{label}-plugin-{version}.zip"
    with atomic_archive_path(zip_path) as tmp_zip, zipfile.ZipFile(tmp_zip, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel in sorted(by_rel):
            mode = 0o755 if rel.startswith("scripts/") and rel.endswith(".py") else 0o644
            write_repro_zip_entry(zf, rel, by_rel[rel].read_bytes(), mode=mode)
        _write_root_legal_notices(zf, workspace_root, skip=set(by_rel))
        count = len(zf.infolist())
    return {f"{label}_plugin_zip_path": str(zip_path), f"{label}_plugin_zip_sha256": hashlib.sha256(zip_path.read_bytes()).hexdigest(), "files_count": count}


def build_grok_plugin_archive(workspace_root: Path, dist_dir: Path) -> dict[str, Any]:
    """Build the deterministic xAI Grok Build plugin `.zip` (`plugin.json` and `.grok-plugin/plugin.json` at root)."""
    required = ("plugin.json", ".grok-plugin/plugin.json", ".mcp.json", "hooks/hooks.json", "scripts/hook_runner.py", "scripts/run_mcp_bridge.py",
                "skills/ai-governance-architect/SKILL.md", "README.md")
    return _build_plugin_dir_archive(workspace_root, dist_dir, "platforms/grok_plugin", "grok", required)


def build_cursor_plugin_archive(workspace_root: Path, dist_dir: Path) -> dict[str, Any]:
    """Build the deterministic Cursor marketplace plugin `.zip` (`.cursor-plugin/plugin.json` at root)."""
    required = (".cursor-plugin/plugin.json", ".mcp.json", "scripts/run_mcp_bridge.py", "rules/compliahead-governance.mdc", "skills/ai-governance-architect/SKILL.md",
                "deeplink.json", "README.md")
    return _build_plugin_dir_archive(workspace_root, dist_dir, "platforms/cursor_plugin", "cursor", required)


def build_windsurf_plugin_archive(workspace_root: Path, dist_dir: Path) -> dict[str, Any]:
    """Build the deterministic Windsurf Cascade plugin `.zip`; refuses any `SKILL.md` or `hooks.json` (WORM-protected names)."""
    required = ("plugin.json", ".windsurf-plugin/plugin.json", ".mcp.json", "scripts/run_mcp_bridge.py", "rules/compliahead-governance.md",
                "workflows/compliance-check.md", "README.md")
    rel_dir = "platforms/windsurf_plugin"
    for fp in collect_clean_runtime_files(workspace_root, (rel_dir,)):
        if fp.name.casefold() in ("skill.md", "hooks.json"):
            raise PermissionError(f"WINDSURF_PLUGIN_PROTECTED_NAME:{fp.relative_to(workspace_root / rel_dir).as_posix()}")
    return _build_plugin_dir_archive(workspace_root, dist_dir, rel_dir, "windsurf", required)
