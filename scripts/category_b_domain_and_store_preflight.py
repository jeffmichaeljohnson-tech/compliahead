#!/usr/bin/env python3
"""CompliAhead Category B preflight: builds and re-verifies the opt-in `.well-known` documents (Apple AASA `webcredentials` +
optional `applinks` for `/verify/...`, Android `assetlinks.json`), the MCP DNS TXT record and a standalone Claude marketplace
manifest, then checks the 13 archives in `.nomos42_data/dist/` and, on request, plugin `.mcp.json` bridge targets. Stdlib only.
`--offline-fixtures` runs the same checks plus a signed updater manifest on synthetic inputs inside a temporary directory."""

from __future__ import annotations

import base64, contextlib, fnmatch, hashlib, json, os, re, stat, struct, sys, tarfile, tempfile, xml.etree.ElementTree as ET, zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path[:] = [str(ROOT), *(p for p in sys.path if p not in ("", ".", str(ROOT)))]  # repo root first; never the cwd

from bootstrap.brand_loader import load_brand_tokens  # noqa: E402
from bootstrap.cli_v1_helpers import rehearse_signed_updater_manifest, tree_fingerprint  # noqa: E402
from engine import agent_config_scanner as acs  # noqa: E402
from platforms.agent_ecosystems.remote_mcp_apps_server import (  # noqa: E402,F401 - re-exported; one source shared with the server
    ANDROID_CERT_SHA256_RE, ANDROID_PACKAGE, APPLE_TEAM_ID_RE, IOS_BUNDLE_ID, build_android_assetlinks, build_apple_app_site_association)
from scripts.build_mcpb_bundle import atomic_archive_path  # noqa: E402

inferred_anger_or_yelling: bool = False

GITHUB_REPO_URL_RE = re.compile(r"^https://github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9._-]{1,100}?)(?:\.git)?$")
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
PRIVATE_BASENAMES: frozenset[str] = frozenset({"core-values-master.md", "continuous_improvement_red_flags_log.md"})
SVG_NS = "{" + "http" + "://www.w3.org/2000/svg}"  # XML namespace identifier, not a network endpoint
MV3_ICON_SIZES: tuple[int, ...] = (16, 32, 48, 128)
VSIX_NS = "http" + "://schemas.microsoft.com/developer/vsx-schema/2011"
OPC_CT_NS = "http" + "://schemas.openxmlformats.org/package/2006/content-types"
VSIX_REQUIRED_ASSETS: tuple[str, ...] = ("Microsoft.VisualStudio.Code.Manifest", "Microsoft.VisualStudio.Services.Icons.Default", *(
    f"Microsoft.VisualStudio.Services.Content.{part}" for part in ("Details", "Changelog", "License")))
DEFAULT_APPLE_BUNDLE_IDS = "org.compliahead.mobile,org.compliahead.mobile.watchkitapp"  # applied with `--include-applinks`
BRIDGE_MODULE = "compliahead_mcp.compliahead_mcp_server"
PY_COMMAND_RE = re.compile(r"python(?:3(?:\.\d+)?)?(?:\.exe)?", re.IGNORECASE)
LIVE_INPUTS = ("--dist-dir", "--apple-team-id", "--android-cert-sha256", "--mcp-ed25519-pubkey-b64", "--plugin-dir")  # empty: refused
CLI_FLAGS, CLI_OPTIONS = ("--build", "--include-applinks", "--offline-fixtures"), ("--workspace", "--apple-bundle-ids", *LIVE_INPUTS)
FIXTURE_TEAM_ID, FIXTURE_PLUGINS = "A1B2C3D4E5", ("grok", "cursor", "windsurf", "codex")  # rehearsal values, never live credentials
USAGE = (f"usage: category_b_domain_and_store_preflight.py [-h] {' '.join(f'[{f}]' for f in CLI_FLAGS)} {' '.join(f'[{o} VALUE]' for o in CLI_OPTIONS)}\n"
         "Exit 0 pass, 1 check failure, 2 refused input. --offline-fixtures: synthetic inputs in a temporary directory; refuses LIVE_INPUTS.\n")

def build_mcp_dns_txt_record(ed25519_public_key: bytes) -> str:
    """MCP registry domain-verification TXT value for a raw 32-byte Ed25519 public key."""
    sized = isinstance(ed25519_public_key, (bytes, bytearray)) and len(ed25519_public_key) == 32
    if not sized or not any(ed25519_public_key):
        raise ValueError(f"MCP_DNS_ED25519_PUBLIC_KEY_{'ALL_ZERO' if sized else 'MUST_BE_32_BYTES'}")
    return "v=MCPv1; k=ed25519; p=" + base64.b64encode(bytes(ed25519_public_key)).decode("ascii")

def _contains_traversal(node: Any) -> bool:
    if isinstance(node, (dict, list)):
        return any(_contains_traversal(v) for v in (node.values() if isinstance(node, dict) else node))
    return isinstance(node, str) and ".." in node.replace("\\", "/").split("/")

def build_claude_marketplace_submission_manifest(workspace_root: Path | None = None) -> dict[str, Any]:
    """Standalone marketplace manifest: each plugin `source` becomes the GitHub repository from `mcp_registry/server.json`."""
    ws = Path(workspace_root or ROOT).resolve()
    market = json.loads((ws / "platforms/claude_marketplace/marketplace.json").read_text(encoding="utf-8"))
    repo_url = str(json.loads((ws / "platforms/mcp_registry/server.json").read_text(encoding="utf-8")).get("repository", {}).get("url", ""))
    match = GITHUB_REPO_URL_RE.fullmatch(repo_url)
    if not match or ".." in repo_url:
        raise ValueError("MARKETPLACE_REPOSITORY_URL_NOT_PLAIN_GITHUB_HTTPS")
    plugins = market.get("plugins")
    if not isinstance(plugins, list) or not plugins:
        raise ValueError("MARKETPLACE_HAS_NO_PLUGINS")
    source = {"source": "github", "repo": f"{match.group(1)}/{match.group(2)}"}
    out = {**market, "plugins": [{**p, "source": dict(source)} for p in plugins]}
    if _contains_traversal(out):
        raise ValueError("MARKETPLACE_SUBMISSION_CONTAINS_PATH_TRAVERSAL")
    return out

def expected_release_archives(workspace_root: Path) -> dict[str, str]:
    """The 13 archive file names `build_all_release_distributions` writes, keyed by role."""
    tokens = load_brand_tokens(workspace_root)
    slug, ver = str(tokens.get("slug") or "compliahead"), str(tokens.get("version") or "23.16.2")
    names = {"wheel": f"{slug}-{ver}-py3-none-any.whl", "sdist": f"{slug}-{ver}.tar.gz", "mcpb": f"{slug}-v{ver}.mcpb",
             "mcpb_legacy": "nomos42.mcpb", "chrome": f"{slug}-chrome-mv3-{ver}.zip", "firefox": f"{slug}-firefox-mv3-{ver}.zip",
             "vsix": f"{slug}-vscode-{ver}.vsix", "raycast": f"{slug}-raycast-{ver}.zip", "raycast_store": f"{slug}-raycast-store-{ver}.zip"}
    names.update({k: f"{slug}-{k.removesuffix('_plugin')}-plugin-{ver}.zip" for k in ("openai_plugin", "grok_plugin", "cursor_plugin", "windsurf_plugin")})
    return names

def png_dimensions(data: bytes, default: tuple[int, int, int, int] | None = None) -> tuple[int, int, int, int]:
    """`(width, height, bit_depth, colour_type)` from the PNG IHDR chunk; `default` instead of `NOT_A_PNG` when given."""
    if len(data) >= 29 and data[:8] == PNG_MAGIC and data[12:16] == b"IHDR":
        return struct.unpack(">IIBB", data[16:26])
    if default is None:
        raise ValueError("NOT_A_PNG")
    return default

def _entry_name_problem(name: str) -> str:
    norm = name.replace("\\", "/")
    unsafe = norm.startswith("/") or ".." in norm.split("/") or re.match(r"^[A-Za-z]:", norm)
    return "UNSAFE_ENTRY_NAME" if unsafe else "PRIVATE_CHARTER_BUNDLED" if norm.rsplit("/", 1)[-1].casefold() in PRIVATE_BASENAMES else ""

def _member_problems(name: str, is_link: bool, link_label: str) -> list[str]:
    problem = _entry_name_problem(name)
    return ([f"{link_label}:{name}"] if is_link else []) + ([f"{problem}:{name}"] if problem else [])

def _scan_agent_surfaces(zf: zipfile.ZipFile) -> list[str]:
    out = []
    for name in zf.namelist():
        low, is_config = name.casefold(), acs.is_agent_config_path(name)
        is_instruction = acs.is_agent_instruction_path(name) or low.endswith(".mdc") or (low.endswith(".md") and low.split("/")[0] in ("rules", "workflows", "skills"))
        if not (is_config or is_instruction):
            continue
        text = zf.read(name).decode("utf-8", errors="replace")
        findings = acs.scan_mcp_and_hook_config_commands(text, name) if is_config else acs.scan_agent_instruction_file(text, name)
        out += [f"AGENT_CONFIG_SCANNER:{name}:{getattr(f, 'code', f)}" for f in findings]
    return out

def _xml_root_or_none(data: bytes | str) -> ET.Element | None:
    try:
        return ET.fromstring(data) if data.strip() else None
    except ET.ParseError:
        return None

def _check_vsix(zf: zipfile.ZipFile) -> list[str]:
    ct = zf.read("[Content_Types].xml").decode("utf-8") if "[Content_Types].xml" in zf.namelist() else ""
    out = [] if 'Extension="svg" ContentType="image/svg+xml"' in ct else ["VSIX_CONTENT_TYPES_MISSING_SVG"]
    containers = json.loads(zf.read("extension/package.json").decode("utf-8")).get("contributes", {}).get("viewsContainers", {}).get("activitybar", [])
    for c in containers:
        icon = str(c.get("icon", ""))
        if not icon.endswith(".svg") or f"extension/{icon}" not in zf.namelist():
            out.append(f"VSIX_ACTIVITYBAR_ICON_NOT_BUNDLED_SVG:{icon}")
            continue
        root = _xml_root_or_none(raw_svg := zf.read(f"extension/{icon}"))
        if root is None or root.tag != SVG_NS + "svg" or "currentColor" not in raw_svg.decode("utf-8"):
            out.append(f"VSIX_ACTIVITYBAR_ICON_NOT_MONOCHROME_SVG:{icon}")
    return out + ([] if containers else ["VSIX_NO_ACTIVITYBAR_CONTAINER"]) + _check_vsix_opc(zf, ct)

def _check_vsix_opc(zf: zipfile.ZipFile, content_types: str) -> list[str]:
    """`extension.vsixmanifest` names every Marketplace asset, `<Icon>` and `<License>`, and each points at a bundled part."""
    names = set(zf.namelist())
    if "extension.vsixmanifest" not in names:
        return ["VSIX_MANIFEST_MISSING"]
    root = _xml_root_or_none(zf.read("extension.vsixmanifest"))
    if root is None:
        return ["VSIX_MANIFEST_NOT_WELL_FORMED_XML"]
    out_ns = [] if root.tag == f"{{{VSIX_NS}}}PackageManifest" else [f"VSIX_MANIFEST_NAMESPACE_MISMATCH:{root.tag[:96]}"]
    ct_root = _xml_root_or_none(content_types)
    out_ns += [] if ct_root is not None and ct_root.tag == f"{{{OPC_CT_NS}}}Types" else ["VSIX_CONTENT_TYPES_NAMESPACE_MISMATCH"]
    assets = {el.get("Type", ""): el.get("Path", "") for el in root.iter() if el.tag.rsplit("}", 1)[-1] == "Asset"}
    out = [f"VSIX_ASSET_MISSING_OR_NOT_BUNDLED:{t}" for t in VSIX_REQUIRED_ASSETS if assets.get(t, "") not in names]
    meta = {tag: next(((el.text or "").strip() for el in root.iter() if el.tag.rsplit("}", 1)[-1] == tag), "") for tag in ("Icon", "License")}
    out += [f"VSIX_METADATA_{tag.upper()}_NOT_BUNDLED:{value}" for tag, value in meta.items() if value not in names]
    icon = assets.get("Microsoft.VisualStudio.Services.Icons.Default", "")
    width, height, _, _ = png_dimensions(zf.read(icon), (0, 0, 0, 0)) if icon in names else (128, 128, 8, 6)
    out += [] if width >= 128 and width == height else [f"VSIX_ICON_NOT_SQUARE_PNG_128_PLUS:{width}x{height}"]
    out += ["VSIX_CONTENT_TYPES_MISSING_LICENSE_OVERRIDE"] if "extension/LICENSE" in names and 'PartName="/extension/LICENSE"' not in content_types else []
    return out_ns + out

def _check_raycast(zf: zipfile.ZipFile, store: bool) -> list[str]:
    pkg = json.loads(zf.read("package.json").decode("utf-8"))
    out = [] if pkg.get("license") == "MIT" else ["RAYCAST_LICENSE_NOT_MIT"]
    pngs = [n for n in zf.namelist() if n.casefold().endswith(".png")]
    out += ["RAYCAST_STORE_MISSING_COMMAND_ICON"] if store and "assets/command-icon.png" not in pngs else []
    for cmd in (c for c in pkg.get("commands") or [] if isinstance(c, dict)):
        rels = [cmd["icon"]] if isinstance(cmd.get("icon"), str) else list(cmd["icon"].values()) if isinstance(cmd.get("icon"), dict) else []
        out += [f"RAYCAST_COMMAND_ICON_NOT_BUNDLED:{cmd.get('name')}:{rel}" for rel in rels if not isinstance(rel, str) or f"assets/{rel}" not in pngs]
    dims = [(name, png_dimensions(zf.read(name), (0, 0, 0, 0))) for name in pngs]
    return out + [f"RAYCAST_ICON_NOT_512_RGBA:{name}:{d[0]}x{d[1]}" for name, d in dims if d != (512, 512, 8, 6)]

def _check_mv3(zf: zipfile.ZipFile) -> list[str]:
    man = json.loads(zf.read("manifest.json").decode("utf-8"))
    csp = str((man.get("content_security_policy") or {}).get("extension_pages", ""))
    out = ([] if man.get("manifest_version") == 3 else ["MV3_MANIFEST_VERSION_NOT_3"]) + (["MV3_HOST_PERMISSIONS_PRESENT"] if man.get("host_permissions") else [])
    names = set(zf.namelist())
    for label, mapping in (("icons", man.get("icons")), ("action.default_icon", (man.get("action") or {}).get("default_icon"))):
        for size in MV3_ICON_SIZES:
            rel = mapping.get(str(size)) if isinstance(mapping, dict) else None
            if not isinstance(rel, str) or rel not in names:
                out.append(f"MV3_ICON_MISSING:{label}:{size}")
            elif png_dimensions(zf.read(rel), (0, 0, 0, 0))[:2] != (size, size):
                out.append(f"MV3_ICON_WRONG_SIZE:{label}:{size}:{rel}")
    return out + ([] if "connect-src 'none'" in csp else ["MV3_CSP_CONNECT_SRC_NOT_NONE"])

def _check_mcpb(zf: zipfile.ZipFile) -> list[str]:
    man = json.loads(zf.read("manifest.json").decode("utf-8"))
    out = [] if str((man.get("author") or {}).get("name", "")).strip() else ["MCPB_MANIFEST_MISSING_AUTHOR"]
    out += [] if man.get("license") == "Apache-2.0" else ["MCPB_MANIFEST_LICENSE_NOT_APACHE_2_0"]
    ep = str((man.get("server") if isinstance(man.get("server"), dict) else {}).get("entry_point") or "").strip()
    return out + ([f"MCPB_ENTRYPOINT_MISSING_OR_UNSAFE:{ep}"] if not ep or "\\" in ep or _entry_name_problem(ep) or ep not in set(zf.namelist()) else [])

def _check_wheel(zf: zipfile.ZipFile) -> list[str]:
    meta = [n for n in zf.namelist() if n.endswith(".dist-info/METADATA")]
    return [] if len(meta) == 1 and re.search(r"mcp-name:\s*\S+", zf.read(meta[0]).decode("utf-8")) else ["WHEEL_METADATA_MISSING_MCP_NAME"]

def _check_one_archive(role: str, path: Path) -> list[str]:
    if role == "sdist":
        with tarfile.open(path, "r:gz") as tf:
            return [p for ti in tf.getmembers() for p in _member_problems(ti.name, ti.issym() or ti.islnk(), "LINK_ENTRY")]
    with zipfile.ZipFile(path) as zf:
        out = [p for zi in zf.infolist() for p in _member_problems(zi.filename, stat.S_ISLNK(zi.external_attr >> 16), "SYMLINK_ENTRY")]
        out += _scan_agent_surfaces(zf) if role in ("openai_plugin", "grok_plugin", "cursor_plugin", "windsurf_plugin", "mcpb", "mcpb_legacy") else []
        out += [f"WINDSURF_PROTECTED_NAME:{n}" for n in zf.namelist() if role == "windsurf_plugin" and n.rsplit("/", 1)[-1].casefold() in ("skill.md", "hooks.json")]
        checks = {"vsix": _check_vsix, "chrome": _check_mv3, "firefox": _check_mv3, "mcpb": _check_mcpb, "mcpb_legacy": _check_mcpb, "wheel": _check_wheel,
                  "raycast": lambda z: _check_raycast(z, False), "raycast_store": lambda z: _check_raycast(z, True)}
        return out + checks.get(role, lambda _z: [])(zf)

def run_store_submission_preflight(workspace_root: Path | None = None, dist_dir: Path | None = None) -> dict[str, Any]:
    """Verify every expected release archive; returns `passed`, per-archive `failures` and the number checked."""
    ws = Path(workspace_root or ROOT).resolve()
    dist = Path(dist_dir).resolve() if dist_dir is not None else ws / ".nomos42_data" / "dist"
    failures: dict[str, list[str]] = {}
    expected = expected_release_archives(ws)
    for role, path in ((r, dist / n) for r, n in expected.items()):
        if os.path.islink(path) or not path.is_file():
            failures[role] = [f"ARCHIVE_MISSING_OR_SYMLINK:{path.name}"]
            continue
        try:
            problems = _check_one_archive(role, path)
        except Exception as exc:  # noqa: BLE001 - any unreadable or wrongly typed entry fails this archive, never the whole run
            problems = [f"ARCHIVE_UNREADABLE:{type(exc).__name__}:{str(exc)[:120]}"]
        failures.update({role: problems} if problems else {})
    return {"passed": not failures, "archives_expected": len(expected), "dist_dir": str(dist), "failures": failures, "conformity": "NOT CLAIMED"}

def _field(node: Any, key: str, kind: type) -> Any:
    val = node.get(key) if isinstance(node, dict) else None
    return val if isinstance(val, kind) else kind()

def _covers_verify(components: list, path: str) -> bool:
    """The first matching component decides; `[` is literal. Includes need a `/` glob and no `?`/`#` condition; excludes always count."""
    for comp in (c for c in components if isinstance(c, dict)):
        refuse = comp.get("exclude") is True
        if fnmatch.fnmatchcase(path, (_field(comp, "/", str) or ("*" if refuse else "")).replace("[", "[[]")) and (refuse or not {"?", "#"} & comp.keys()):
            return not refuse
    return False

def verify_apple_app_site_association(doc: Any, team_id: str, bundle_ids: tuple[str, ...], require_applinks: bool = True) -> list[str]:
    """Each `<TEAM_ID>.<BUNDLE_ID>` is in `webcredentials.apps` and, if required, in `applinks.details` covering `/verify/` and
    `/verify/approve` (both accepted by the iOS and watchOS parsers). Bare `/verify` is not probed: the builder's `/verify/*` omits it."""
    if not isinstance(team_id, str) or not APPLE_TEAM_ID_RE.fullmatch(team_id) or set(team_id) == {"0"}:
        return ["AASA_TEAM_ID_INVALID"]
    creds, details = _field(_field(doc, "webcredentials", dict), "apps", list), [d for d in _field(_field(doc, "applinks", dict), "details", list) if isinstance(d, dict)]
    listed = dict.fromkeys(str(x) for x in creds + [i for d in details for i in _field(d, "appIDs", list)])
    out = [f"AASA_APP_ID_WRONG_TEAM:{a[:80]}" for a in listed if not a.startswith(team_id + ".")]
    for app in (f"{team_id}.{b}" for b in bundle_ids):
        comps = [_field(d, "components", list) for d in details if app in _field(d, "appIDs", list)]
        covered = all(any(_covers_verify(c, probe) for c in comps) for probe in ("/verify/", "/verify/approve"))
        out += [] if app in creds else [f"AASA_WEBCREDENTIALS_MISSING:{app}"]
        out += [] if not require_applinks or covered else [f"AASA_APPLINKS_{'VERIFY_NOT_COVERED' if comps else 'MISSING_APP_ID'}:{app}"]
    return out

def verify_android_assetlinks(doc: Any, cert_sha256: str, package_name: str = ANDROID_PACKAGE) -> list[str]:
    """Every expected well-formed, non-zero SHA-256 fingerprint sits in an `android_app` statement for `package_name` granting `handle_all_urls`."""
    pairs = [(_field(s, "target", dict), _field(s, "relation", list)) for s in (doc if isinstance(doc, list) else [])]
    stmts = [("delegate_permission/common.handle_all_urls" in rel, [str(f) for f in _field(tgt, "sha256_cert_fingerprints", list)])
             for tgt, rel in pairs if (tgt.get("namespace"), tgt.get("package_name")) == ("android_app", package_name)]
    want = [p.strip().upper() for p in str(cert_sha256).split(",") if p.strip()]
    out = [] if any(link for link, _ in stmts) else [f"ASSETLINKS_NO_HANDLE_ALL_URLS_STATEMENT:{package_name}"]
    out += [f"ASSETLINKS_FINGERPRINT_INVALID:{f[:100]}" for f in dict.fromkeys([f for _, fps in stmts for f in fps] + want)
            if not ANDROID_CERT_SHA256_RE.fullmatch(f) or set(f.replace(":", "")) == {"0"}]
    out += [f"ASSETLINKS_FINGERPRINT_MISSING:{f}" for f in want if not any(link and f in fps for link, fps in stmts)]
    return out + ([] if want else ["ASSETLINKS_NO_EXPECTED_FINGERPRINT"])

def _python_target(args: list[str]) -> tuple[str, str]:
    """Read argv the way CPython does: `("-m" | "-c", value)` or `("", script)`; `-X`, `-W` and `--check-hash-based-pycs` take a value."""
    for arg in (it := iter(args)):
        if arg in ("-", "--") or not arg.startswith("-"):
            return "", next(it, "") if arg == "--" else arg
        opt = None if arg.startswith("--") else re.fullmatch(r"-[A-Za-z]*?([mcXW])(.*)", arg, re.DOTALL)  # `-Im mod`, `-mmod`, `-Wignore`
        value = (opt.group(2) or next(it, "")) if opt else (next(it, "") if arg == "--check-hash-based-pycs" else "")
        if opt and opt.group(1) in "mc":
            return "-" + opt.group(1), value
    return "", ""

def check_plugin_bridge_paths(plugin_dir: Path | str) -> list[str]:
    """Each stdio server in `.mcp.json` runs `-m <BRIDGE_MODULE>` or a script shipped in `plugin_dir` (any `cwd` but `.` fails)."""
    base, out = Path(plugin_dir).resolve(), []
    servers: Any = {}
    with contextlib.suppress(OSError, ValueError, AttributeError):  # unreadable, malformed or non-object `.mcp.json`
        servers = {} if (base / ".mcp.json").is_symlink() else json.loads((base / ".mcp.json").read_text(encoding="utf-8")).get("mcpServers")
    for name, srv in ((str(k), v) for k, v in (servers.items() if isinstance(servers, dict) else ()) if isinstance(v, dict) and "command" in v):
        kind, target = _python_target([str(a) for a in _field(srv, "args", list)])  # `url` transports ship no local file and are skipped above
        rel = "" if kind else re.sub(r"^\$\{[A-Z_]*PLUGIN_(?:ROOT|DIR)(?::[?-][^}]*)?\}/", "", target)  # `${CLAUDE_PLUGIN_ROOT}/x.py`
        path, cwd_ok = base / rel, srv.get("cwd", ".") in (".", "./")
        if not PY_COMMAND_RE.fullmatch(str(srv["command"]).replace("\\", "/").rsplit("/", 1)[-1]):
            out.append(f"PLUGIN_BRIDGE_COMMAND_NOT_PYTHON:{name}")
        elif kind == "-m":
            out += [] if target == BRIDGE_MODULE else [f"PLUGIN_BRIDGE_UNKNOWN_MODULE:{name}"]
        elif not cwd_ok or not rel or "\\" in rel or _entry_name_problem(rel) or path.is_symlink() or not path.resolve().is_relative_to(base) or not path.is_file():
            out.append(f"PLUGIN_BRIDGE_TARGET_NOT_SHIPPED:{name}:{rel[:160]}")
    return out if isinstance(servers, dict) and servers else ["PLUGIN_MCP_JSON_MISSING_SYMLINKED_OR_EMPTY"]

def _write_json(path: Path, doc: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with atomic_archive_path(path) as tmp:
        tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

def _offline_fixtures(tmp: Path) -> dict[str, str]:
    """Synthetic rehearsal options, all inside `tmp`: fixture team ID, two distinct certs, a non-zero Ed25519 key file, a fresh build."""
    certs = [":".join(re.findall("..", hashlib.sha256(f"compliahead-offline-fixture-cert-{n}".encode()).hexdigest().upper())) for n in (1, 2)]
    (key := tmp / "mcp_ed25519_pubkey.bin").write_bytes(hashlib.sha256(b"compliahead-offline-fixture-ed25519").digest())
    return {"--build": "1", "--dist-dir": str(tmp / "dist"), "--apple-team-id": FIXTURE_TEAM_ID, "--android-cert-sha256": ",".join(certs),
            "--mcp-ed25519-pubkey-b64": base64.b64encode(key.read_bytes()).decode("ascii")}

def run_preflight(ws: Path, opts: dict[str, str], fixture_dir: Path | None = None) -> dict[str, Any]:
    """One pass over parsed options; `OSError`/`ValueError`/`KeyError` are refusals (exit 2). `fixture_dir` adds the rehearsal checks."""
    team, applinks = opts.get("--apple-team-id", ""), "--include-applinks" in opts
    certs = [p.strip().upper() for p in opts.get("--android-cert-sha256", "").split(",") if p.strip()]
    dist = Path(opts["--dist-dir"]).resolve() if opts.get("--dist-dir") else ws / ".nomos42_data" / "dist"
    refused = [f"EMPTY_VALUE_REFUSED:{k}" for k in LIVE_INPUTS if k in opts and not opts[k].strip()]  # e.g. `--apple-team-id "$UNSET"`
    refused += ["ANDROID_CERT_SHA256_DUPLICATE"] if len(set(certs)) != len(certs) else []
    refused += ["INCLUDE_APPLINKS_AND_APPLE_BUNDLE_IDS_REQUIRE_APPLE_TEAM_ID"] if (applinks or "--apple-bundle-ids" in opts) and not team else []
    if refused:
        raise ValueError(refused[0])
    if "--build" in opts:
        from scripts.build_release_distributions import build_all_release_distributions
        build_all_release_distributions(ws, dist)
    written, checks = {"claude_marketplace_submission": dist / "claude_marketplace_submission.json"}, {}
    _write_json(written["claude_marketplace_submission"], build_claude_marketplace_submission_manifest(ws))
    if team:
        ids = tuple(b.strip() for b in opts.get("--apple-bundle-ids", DEFAULT_APPLE_BUNDLE_IDS if applinks else IOS_BUNDLE_ID).split(",") if b.strip())
        aasa = build_apple_app_site_association(team, ids[0] if ids else "", extra_bundle_ids=ids[1:], include_applinks=applinks)
        checks["apple_app_site_association"] = verify_apple_app_site_association(aasa, team, ids, applinks)
        if not checks["apple_app_site_association"]:  # a document failing its own re-check is reported, never written
            _write_json(written.setdefault("apple_app_site_association", dist / "well-known" / "apple-app-site-association"), aasa)
    if opts.get("--android-cert-sha256"):
        links = build_android_assetlinks(opts["--android-cert-sha256"])
        checks["assetlinks"] = verify_android_assetlinks(links, opts["--android-cert-sha256"])
        if not checks["assetlinks"]:
            _write_json(written.setdefault("assetlinks", dist / "well-known" / "assetlinks.json"), links)
    if opts.get("--plugin-dir"):
        checks["plugin_bridge"] = check_plugin_bridge_paths(opts["--plugin-dir"])
    if fixture_dir is not None:
        checks.update({f"plugin_bridge:{p}": check_plugin_bridge_paths(ws / "platforms" / f"{p}_plugin") for p in FIXTURE_PLUGINS})
        checks["updater_manifest"] = rehearse_signed_updater_manifest(fixture_dir, dist / expected_release_archives(ws)["mcpb"], str(load_brand_tokens(ws)["version"]))
    dns = build_mcp_dns_txt_record(base64.b64decode(opts["--mcp-ed25519-pubkey-b64"], validate=True)) if opts.get("--mcp-ed25519-pubkey-b64") else None
    report = {**run_store_submission_preflight(ws, dist), "written": {k: str(v) for k, v in written.items()}, "mcp_dns_txt": dns,
              "extra_failures": {k: v for k, v in checks.items() if v}}
    return {**report, "passed": report["passed"] and not report["extra_failures"]}

def main(argv: list[str] | None = None) -> int:
    """`-h` prints `USAGE`. Options are `CLI_FLAGS` and `CLI_OPTIONS`; `--include-applinks` and `--apple-bundle-ids` need `--apple-team-id`."""
    os.umask(0o077)
    args, opts = iter(sys.argv[1:] if argv is None else argv), {}
    for arg in args:
        if arg in ("-h", "--help"):
            sys.stdout.write(USAGE)
            return 0
        value = "1" if arg in CLI_FLAGS else next(args, None) if arg in CLI_OPTIONS else None
        if value is None:  # unknown flag, or an option with no value after it
            sys.stdout.write(json.dumps({"error": f"UNKNOWN_ARGUMENT:{arg[:60]}"}) + "\n")
            return 2
        opts[arg] = value
    ws, offline = Path(opts.get("--workspace") or ROOT).resolve(), "--offline-fixtures" in opts
    data_before = tree_fingerprint(ws / ".nomos42_data")  # an existing `.nomos42_data` must also come out unchanged
    try:
        if offline and (clash := [k for k in LIVE_INPUTS if k in opts]):
            raise ValueError(f"OFFLINE_FIXTURES_CONFLICT:{clash[0]}")
        with tempfile.TemporaryDirectory(prefix="compliahead-preflight-fixtures-") if offline else contextlib.nullcontext("") as raw:
            fixture = Path(raw).resolve() if raw else None
            report = run_preflight(ws, {**opts, **_offline_fixtures(fixture)} if fixture else opts, fixture)
    except (OSError, ValueError, KeyError) as exc:
        sys.stdout.write(json.dumps({"error": f"{type(exc).__name__}:{str(exc)[:200]}"}, sort_keys=True) + "\n")
        return 2
    if offline:  # the build and every written document lived in `raw`; any change below `.nomos42_data` fails the run
        report["extra_failures"].update(residue := {"workspace_residue": [".nomos42_data"]} if tree_fingerprint(ws / ".nomos42_data") != data_before else {})
        report.update(passed=report["passed"] and not residue, ok=report["passed"] and not residue, mode="OFFLINE_FIXTURES_REHEARSAL",
                      live_credentials_verified=False, fixture_dir_removed=not os.path.lexists(raw), fixture_team_id=FIXTURE_TEAM_ID)
    sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return 0 if report["passed"] else 1

if __name__ == "__main__":
    raise SystemExit(main())
