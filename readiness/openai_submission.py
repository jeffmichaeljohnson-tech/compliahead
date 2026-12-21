"""Offline checks for CompliAhead's desktop upload. Never execute an input ZIP."""
from __future__ import annotations

from hashlib import sha256
from io import BytesIO
import json
from pathlib import PurePosixPath
import re
import stat
import struct
import unicodedata
from zipfile import BadZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile

from bootstrap.runtime_status import CORE, VERSION

NAME = "compliahead-autopilot"
SCHEMA = "https://agent-plugins.org/schemas/1.0.0/"
ENTRY = "runtime/readiness/openai_desktop.py"
ICONS = {"logo": "assets/logo.png", "composerIcon": "assets/icon-composer.png",
         "composerIconDark": "assets/icon-composer-dark.png"}
PAGES = {"websiteURL": "https://compliahead.org", "supportURL": "https://compliahead.org/support",
         "privacyPolicyURL": "https://compliahead.org/privacy", "termsOfServiceURL": "https://compliahead.org/terms"}
DATA = {"bootstrap/questionnaire_catalog.json", "governance/brand_tokens.json",
        "governance/AIMS_AND_GDPR_CHARTER.json", "governance/REQUIREMENTS_LOCK.json",
        "standards/profiles_and_industry_packs.json", "standards/crosswalk_matrix.json",
        "standards/domain_rules.json", "standards/open_source_arena_catalog.json",
        "standards/webauthn_stepup_contract.json"}
MODULES = {"apps/autopilot", "apps/command_center", "apps/verification", "arena", "bootstrap",
           "cloud", "compliahead_mcp", "engine", "engine/domains", "platforms/agent_ecosystems",
           "platforms/marketplaces_and_oems", "shields"}
REQUIRED = set(CORE) | {"readiness/openai_desktop.py", "bootstrap/media_provenance.py",
                        "compliahead_mcp/compliahead_mcp_server.py", "compliahead_mcp/nomos_mcp_server.py",
                        "apps/verification/loopback_http_guard.py", "readiness/verifier.py", "readiness/verify_genesis.py",
                        "readiness/__init__.py", "engine/domains/privacy_data_and_explainability_engine.py"} | DATA
ROOT_FILES = {"plugin.json", "mcp.json", "LICENSE", "THIRD_PARTY_NOTICES.md", *ICONS.values()}


def runtime_file(name):
    if name in REQUIRED or name in {"apps/__init__.py", "platforms/__init__.py",
                                    "platforms/browser_extension/__init__.py", "platforms/browser_extension/build_manifests.py"}:
        return True
    path = PurePosixPath(name)
    return path.parent.as_posix() in MODULES and bool(re.fullmatch(r"[a-zA-Z_]\w*\.py", path.name))


def connection():
    return {"$schema": SCHEMA + "mcp.schema.json", "mcpServers": {NAME: {
        "type": "stdio", "command": "python3", "args": ["-I", "-B", "-S", "${PLUGIN_ROOT}/" + ENTRY]}}}


def _unique(items):
    data = dict(items)
    if len(items) != len(data):
        raise ValueError("Duplicate JSON key")
    return data


def _object(raw):
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    if type(data) is not dict:
        raise ValueError("Expected JSON object")
    return data


def _text(s, limit):
    return (type(s) is str and s.strip() and len(s) <= limit and
            all(unicodedata.category(c) not in {"Cf", "Cc", "Cs", "Zl", "Zp"} for c in s))


def _check_manifest(manifest):
    if (set(manifest) != {"$schema", "name", "version", "author", "description", "extensions"}
            or manifest["$schema"] != SCHEMA + "plugin.schema.json"
            or manifest["name"] != NAME or manifest["version"] != VERSION
            or not _text(manifest["description"], 4000)):
        raise ValueError("Check the root plugin manifest")
    extensions = manifest["extensions"]
    if type(extensions) is not dict or set(extensions) != {"com.openai"}:
        raise ValueError("Check portable extensions")
    ext = extensions["com.openai"]
    if type(ext) is not dict or set(ext) != {"interface", "review", "publication"}:
        raise ValueError("Unexpected desktop extension or apps declaration")
    ui = ext["interface"]
    if type(ui) is not dict or "screenshots" in ui:
        raise ValueError("Remove interface.screenshots")
    fields = {"displayName": 30, "shortDescription": 30, "longDescription": 4000, "developerName": 80}
    for key, limit in fields.items():
        if not _text(ui.get(key), limit):
            raise ValueError("Check listing field " + key)
    if (set(ui) != {*fields, *PAGES, *ICONS, "brandColor", "category", "capabilities", "defaultPrompt"}
            or ui["category"] != "Developer Tools" or ui["developerName"] != manifest["author"]["name"]
            or not re.fullmatch(r"#[a-fA-F0-9]{6}", ui["brandColor"])
            or ui["capabilities"] != ["Interactive", "Read", "Write"]):
        raise ValueError("Check desktop listing fields")
    for key, url in PAGES.items():
        if ui.get(key) != url:
            raise ValueError("Check listing URL " + key)
    prompts = ui["defaultPrompt"]
    if (type(prompts) is not list or not 1 <= len(prompts) <= 3
            or any(not _text(s, 128) or "@" in s for s in prompts)
            or len({" ".join(s.casefold().split()) for s in prompts}) != len(prompts)
            or ext["review"] != {"prompts": prompts}
            or set(ext["publication"]) != {"release_notes"}
            or not _text(ext["publication"]["release_notes"], 1000)):
        raise ValueError("Check prompts and release notes")
    return ui


def _members(z):
    items = z.infolist()
    if not 1 <= len(items) <= 5000 or sum(i.file_size for i in items) > 32 * 1024**2:
        raise ValueError("Unexpected desktop package size")
    seen = set()
    for item in items:
        name = item.filename
        canonical = unicodedata.normalize("NFC", name).casefold()
        if (canonical in seen or item.orig_filename != name or len(name.split("/")) > 20
                or not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", name)
                or any(part.startswith(".") for part in name.split("/"))
                or stat.S_IFMT(item.external_attr >> 16) not in (0, stat.S_IFREG)
                or item.flag_bits & 1 or item.compress_type not in (ZIP_STORED, ZIP_DEFLATED)
                or not 0 < item.file_size <= 5 * 1024**2):
            raise ValueError("Invalid or duplicate archive member")
        if name not in ROOT_FILES and not (name.startswith("runtime/") and runtime_file(name[8:])):
            raise ValueError("Unexpected desktop package member")
        seen.add(canonical)
    if not (ROOT_FILES | {"runtime/" + s for s in REQUIRED}) <= set(z.namelist()):
        raise ValueError("Incomplete desktop package")
    if z.testzip() is not None:
        raise ValueError("Invalid archive checksum")


def inspect_package(blob):
    """Check transport and presentation independently of the editor kit's pinned hash."""
    if len(blob) > 16 * 1024**2:
        raise ValueError("Unexpected compressed size")
    try:
        with ZipFile(BytesIO(blob)) as z:
            _members(z)
            ui = _check_manifest(_object(z.read("plugin.json")))
            if _object(z.read("mcp.json")) != connection():
                raise ValueError("Unexpected local MCP command")
            for key, path in ICONS.items():
                raw = z.read(path)
                if ui[key] != "./" + path or raw[:16] != b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR":
                    raise ValueError("Check icon reference or format")
                w, h = struct.unpack(">II", raw[16:24])
                if w != h or not (256 if key == "logo" else 48) <= w <= 4096:
                    raise ValueError("Check icon dimensions")
            charter = _object(z.read("runtime/governance/AIMS_AND_GDPR_CHARTER.json"))
            if (charter["workspace_root"] != "." or charter["upstream_constitutional_bindings"]["core_values_master_sha256"]
                    or _object(z.read("runtime/governance/brand_tokens.json"))["version"] != VERSION):
                raise ValueError("Check packaged runtime metadata")
            return dict(version=VERSION, sha256=sha256(blob).hexdigest(), files=len(z.namelist()),
                        listing_lengths=[len(ui[k]) for k in ("displayName", "shortDescription")],
                        desktop_only=True, submitted=False, portal_verified=False, listing_pages_verified=False)
    except (BadZipFile, KeyError, TypeError, struct.error, RecursionError) as exc:
        raise ValueError("Invalid desktop ZIP or manifest") from exc
