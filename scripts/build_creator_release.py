"""Build a local creator kit from a clean checkout. Do not publish or change source versions."""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors
from bootstrap.plugin_bridge_inputs import parse_bridge_manifest
from scripts.build_extension_archives import (
    build_cursor_plugin_archive, build_grok_plugin_archive, build_openai_plugin_archive,
    build_windsurf_plugin_archive, write_repro_zip_entry,
)
from scripts.build_release_distributions import (
    PACKAGE_VERSION as BASE, WHEEL_INCLUDE_PATHS, build_pep427_wheel, collect_clean_runtime_files,
    sanitize_bundled_payload, verify_release_archives_cleanliness,
)

VERSION = "23.16.2"
KIT = f"compliahead-creator-kit-{VERSION}.zip"
MAC_KIT = f"compliahead-creator-kit-{VERSION}-macos-arm64.zip"
WHEEL = f"compliahead-{VERSION}-py3-none-any.whl"
HOSTS = {"openai": build_openai_plugin_archive, "cursor": build_cursor_plugin_archive,
         "grok": build_grok_plugin_archive, "windsurf": build_windsurf_plugin_archive}
MANIFESTS = {"openai": ("plugin.json", ".codex-plugin/plugin.json"),
             "cursor": (".cursor-plugin/plugin.json", "deeplink.json"),
             "grok": ("plugin.json", ".grok-plugin/plugin.json"),
             "windsurf": ("plugin.json", ".windsurf-plugin/plugin.json")}
RUNTIME = {
    "governance/brand_tokens.json", "bootstrap/brand_loader.py", "bootstrap/runtime_status.py",
    "apps/command_center/static/index.html", "apps/command_center/static/sensor_sdk.js",
    "apps/command_center/inchat_cards.py", "platforms/agent_ecosystems/mcp_jsonrpc_router.py",
    "platforms/agent_ecosystems/mcp_binder_io.py", "platforms/agent_ecosystems/mcp_studio_assets.py",
    "platforms/agent_ecosystems/rest_openapi_gateway.py",
}
BEFORE_SETUP = """Before you install
CompliAhead is a free, open-source community project. The software is provided
as is under Apache-2.0. Review sections 7 and 8 for warranty and liability limits.
You decide whether to use it and assume the risks described in that license.
Back up your project first. Check your permissions and review the final files
before publishing. A successful check cannot guarantee compliance or ownership.

License     https://www.apache.org/licenses/LICENSE-2.0
Privacy     https://compliahead.org/privacy
Site terms  https://compliahead.org/terms
Support     https://compliahead.org/support
Security    https://compliahead.org/security
"""
START = f"""CompliAhead {VERSION} • Local creator kit

{BEFORE_SETUP}
Extract the complete trusted kit into a new writable folder outside your project.
Keep your previous installation for recovery. Use Python 3.11 or later with venv and pip.

On Mac, double-click Start CompliAhead.app. On Windows, open Start CompliAhead.pyw
with Python and Tk. Choose a project or try the demo with sample files.
Closing the launcher stops Studio. An enabled sign-in worker can continue local checks.
Try demo rehearses a launch with sample video, website and software files.
It checks credits, replacement, undo and a restart with changed permissions without publishing.
Host account checks need Studio and a compatible host. The Mac build is locally signed, without Apple
notarization. If your system blocks it, leave those protections in place.

In Onboarding, choose your folders and run a first local scan or continue through setup.
Project overview in Organizer shows saved checks and where a review is still needed.
Use Check enabled sources for a read-only refresh of previously authorized YouTube
and verified website monitoring. Local launch review works without either connection.
Session activity shows temporary counts on this page. Reload to clear them.
In Studio open Setup guide and choose Connect an editor. Review the suggested changes
before adding a local connection. The entry applies across that editor's projects.
Use Manage destinations to select accounts already offered by your host.

Optional command line
Open Terminal in this folder. On Windows replace python3 with py -3.

Try the offline demonstration with sample media and simulated accounts
    python3 -I setup_compliahead.py --demo

Open Studio for your project (replace the example path)
    python3 -I setup_compliahead.py --project "/path/to/project"

The first run installs the matching local wheel into .compliahead-runtime in this folder.
Close Studio before repair. Allow space for a second runtime. Repair keeps the previous
installation in a .compliahead-recovery-* folder in this kit. If the runtime belongs
to another kit, extract a fresh copy separately.
Studio opens on this device. Use Setup guide to choose folders and prepare editor settings.
Only install the ZIP for your editor. Run its local server and hooks with the kit's Python.
Use .compliahead-runtime/bin/python on macOS or Linux, or .compliahead-runtime/Scripts/python.exe
on Windows. If your editor uses python3 from PATH, start it from a shell with that environment
active. Confirm compliahead_readiness_status in the editor and check hooks separately.
The four editor archives are separate from this outer kit. No accounts are connected by setup.

For a damaged installation run python3 -I setup_compliahead.py --repair in this folder.
For an upgrade, extract the new kit separately, try its demo and reconnect the editor.
To return to the prior version close Studio and reconnect the matching older editor and runtime.
Your project and saved evidence stay outside the kit. Maintenance commands are in Setup guide.
"""


def _creator_bridge(data, *, staged=False):
    config, local = parse_bridge_manifest(data)
    servers = config["mcpServers"]
    if not staged and "compliahead-remote" not in local:
        servers.pop("compliahead-remote", None)
    if len(local) != 1 or servers != local:
        raise ValueError("Expected one local bridge")
    server = next(iter(local.values()))
    targets = (["-I", "scripts/run_mcp_bridge.py"], ["-I", "./scripts/run_mcp_bridge.py"])
    if (server["command"] != "python3" or server.get("args") not in targets
            or server.get("cwd", ".") not in (".", "./")):
        raise ValueError("Unexpected local bridge command")
    env = server.get("env", {})
    if not staged:
        env.pop("PATH", None)
    if any(key.upper() == "PATH" for key in env):
        raise ValueError("Unexpected editor PATH override")
    return config


def creator_plugin_payload(relative, data):
    """Prepare the local editor configuration used by both release paths."""
    path = Path(relative)
    if relative.startswith("platforms/") and relative.split("/")[1] in (
            "codex_plugin", "grok_plugin", "cursor_plugin", "windsurf_plugin"):
        if relative.startswith("platforms/codex_plugin/") and path.name == "plugin.json":
            manifest = json.loads(data)
            manifest["description"] = ("Review project readiness, prepare media credits and check supported "
                                       "publishing actions with the matching local CompliAhead runtime.")
            if "extensions" in manifest:
                interface = manifest["extensions"]["com.openai"]["interface"]
                interface["shortDescription"] = "Local project checks, media credits and launch reviews."
                interface["longDescription"] = manifest["description"]
                interface["displayName"] = "CompliAhead — Creator Launch Review"
            else:
                manifest["displayName"] = "CompliAhead — Creator Launch Review"
            data = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode()
        if path.name in ("mcp.json", ".mcp.json"):
            config = _creator_bridge(data)
            data = (json.dumps(config, indent=2) + "\n").encode()
    return data


def _stage(source, stage):
    if BASE != VERSION:
        raise ValueError("Distribution and creator versions differ")
    paths = set(RUNTIME)
    for host, names in MANIFESTS.items():
        folder = "platforms/" + ("codex" if host == "openai" else host) + "_plugin/"
        paths.update(folder + name for name in (*names, "scripts/run_mcp_bridge.py"))
    paths.add("platforms/codex_plugin/scripts/hook_runner.py")
    for path in collect_clean_runtime_files(source, (*WHEEL_INCLUDE_PATHS, "LICENSE", "THIRD_PARTY_NOTICES.md", "README.md")):
        relative = path.relative_to(source).as_posix()
        if path.lstat().st_nlink != 1:
            raise ValueError("Expected a single regular source file")
        data = sanitize_bundled_payload(relative, path.read_bytes())
        if relative in paths:
            if VERSION.encode() not in data:
                raise ValueError(f"Unexpected source version in {relative}")
            paths.remove(relative)
        data = creator_plugin_payload(relative, data)
        target = stage / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    if paths:
        raise ValueError(f"Missing versioned inputs: {sorted(paths)}")


def _single_plugin(data):
    """Keep the editor plugin separate from the repository's marketplace catalog."""
    out = io.BytesIO()
    with ZipFile(io.BytesIO(data)) as src, ZipFile(out, "w") as dest:
        for member in src.infolist():
            if member.filename != "marketplace.json":
                dest.writestr(member, src.read(member))
    return out.getvalue()


def _check(entries):
    required = {WHEEL} | {f"compliahead-{host}-plugin-{VERSION}.zip" for host in HOSTS}
    if entries.keys() != required:
        raise ValueError("Expected the matching runtime and four plugins")
    for name, blob in entries.items():
        with ZipFile(io.BytesIO(blob)) as archive:
            names = archive.namelist()
            if len(names) != len(set(names)) or archive.testzip():
                raise ValueError("Archive inspection failed")
            if name == WHEEL:
                meta = archive.read(f"compliahead-{VERSION}.dist-info/METADATA").splitlines()
                if (f"Version: {VERSION}".encode() not in meta or
                        json.loads(archive.read("governance/brand_tokens.json"))["version"] != VERSION or
                        f'VERSION = "{VERSION}"'.encode() not in archive.read("bootstrap/runtime_status.py")):
                    raise ValueError("Runtime version mismatch")
                for item in ("readiness/creator_launch.py", "readiness/packaged_launch.py",
                             "readiness/creator_endurance.py", "bootstrap/creator_pilot.py",
                             "apps/command_center/static/creator_pilot.js",
                             "bootstrap/launch_assistance.py", "apps/command_center/static/launch_assistance.js",
                             "readiness/creator_assistance.py",
                             "bootstrap/launch_bundle.py", "bootstrap/launch_preferences.py",
                             "apps/command_center/static/launch_bundle.js", "readiness/creator_bundle.py",
                             "apps/command_center/static/media_changes.js", "bootstrap/media_changes.py",
                             "readiness/creator_changes.py",
                             "apps/autopilot/media_progress.py", "apps/command_center/static/media_progress.js",
                             "readiness/creator_progress.py",
                             "readiness/creator_corrections.py",
                             "bootstrap/correction_drafts.py",
                             "bootstrap/correction_preferences.py",
                             "bootstrap/creator_standards.py",
                             "bootstrap/processing_modes.py",
                             "bootstrap/platform_coverage.py",
                             "bootstrap/policy_obligations.py",
                             "bootstrap/jurisdiction_coverage.py",
                             "bootstrap/launch_coordinator.py",
                             "bootstrap/audit_packet.py", "bootstrap/website_products.py",
                             "apps/command_center/static/creator_standards.js",
                             "apps/command_center/static/processing_modes.js",
                             "apps/command_center/static/platform_coverage.js",
                             "apps/command_center/static/policy_obligations.js",
                             "apps/command_center/static/jurisdiction_coverage.js",
                             "apps/command_center/static/launch_coordinator.js",
                             "apps/command_center/static/audit_packet.js",
                             "apps/command_center/static/creator_controls.css",
                             "apps/autopilot/processing_worker.py",
                             "apps/command_center/creator_routes.py",
                             "readiness/creator_acceptance.py",
                             "apps/autopilot/correction_history.py",
                             "apps/autopilot/media_corrections.py",
                             "apps/command_center/static/media_corrections.js",
                             "bootstrap/connector_check.py", "bootstrap/jurisdiction_additions.py",
                             "bootstrap/destination_monitor.py",
                             "apps/command_center/static/setup_guide.js", "compliahead_mcp/nomos_mcp_server.py"):
                    if not archive.read(item):
                        raise ValueError("Missing creator runtime component")
                continue
            host = name.split("-")[1]
            if any(json.loads(archive.read(p))["version"] != VERSION for p in MANIFESTS[host]):
                raise ValueError("Editor version mismatch")
            required = {".mcp.json", "mcp.json"} if host == "openai" else {".mcp.json"}
            if not required.issubset(names):
                raise ValueError("Missing editor bridge manifest")
            config = _creator_bridge(archive.read(".mcp.json"), staged=True)
            if "mcp.json" in names:
                mirror = _creator_bridge(archive.read("mcp.json"), staged=True)
                if mirror["mcpServers"] != config["mcpServers"]:
                    raise ValueError("Conflicting editor bridge declarations")
            scripts = ["scripts/run_mcp_bridge.py"]
            if host == "openai":
                scripts.append("scripts/hook_runner.py")
            if any(f'EXPECTED_VERSION = "{VERSION}"'.encode() not in archive.read(p) for p in scripts):
                raise ValueError("Bridge version mismatch")


def assemble(source=ROOT, *, mac_runtime=None):
    """Create deterministic bytes in a private build directory before writing an output."""
    with tempfile.TemporaryDirectory(prefix="creator-kit-") as temp:
        work = Path(temp).resolve()
        stage, out = work / "source", work / "output"
        out.mkdir()
        _stage(source, stage)
        build_pep427_wheel(stage, out)
        for build in HOSTS.values():
            build(stage, out)
        verify_release_archives_cleanliness(list(out.iterdir()), [])
        entries = {p.name: p.read_bytes() for p in out.iterdir()}
        plugin = f"compliahead-openai-plugin-{VERSION}.zip"
        entries[plugin] = _single_plugin(entries[plugin])
        _check(entries)
        digests = {key: hashlib.sha256(blob).hexdigest() for key, blob in entries.items()}
        installer = (stage / "readiness/installed_launch.py").read_text(encoding="utf-8")
        marker = "PAYLOADS = {}"
        if installer.count(marker) != 1:
            raise ValueError("Unexpected setup template")
        entries["setup_compliahead.py"] = installer.replace(marker, "PAYLOADS = " + json.dumps(digests, sort_keys=True)).encode()
        from scripts.build_creator_launcher import MAC_BIN, launcher_files
        from scripts.build_macos_app_bundle import render_icns, render_icon_png
        icon = render_icns(render_icon_png(128), render_icon_png(256))
        digest = ""
        start = START
        executable = {MAC_BIN}
        if mac_runtime is not None:
            if sys.platform != "darwin":
                raise ValueError("Build the Apple silicon kit on macOS")
            from readiness.bundled_runtime import FOLDER, PROGRAM, INDEX
            from scripts.build_creator_runtime import runtime_entries
            entries.update(runtime_entries(mac_runtime))
            executable.add(FOLDER + "/" + PROGRAM)
            digest = hashlib.sha256(entries[INDEX]).hexdigest()
            start = (f"CompliAhead {VERSION} • Apple silicon • macOS 12 or later\n\n{BEFORE_SETUP}\n"
                     "Extract the complete kit into its own writable folder outside your project.\n"
                     "Double-click Start CompliAhead.app and choose Try demo or Choose project.\n"
                     "Python is included. Keep this folder together and in place after setup.\n"
                     "Use Repair installation for the local environment. If kit files change,\n"
                     "extract a fresh trusted copy separately. See CompliAhead Python/NOTICE.txt.\n"
                     "Closing the launcher" + START.split("Closing the launcher", 1)[1].split("Optional command line")[0]
                     + START[START.index("The first run"):START.index("For a damaged installation")])
        entries.update(launcher_files(entries["setup_compliahead.py"], VERSION, icon, digest))
        entries["START-HERE.txt"] = start.encode()
        manifest = {key: hashlib.sha256(data).hexdigest() for key, data in entries.items()}
        entries["manifest.json"] = (json.dumps(dict(version=VERSION, sha256=manifest), sort_keys=True, indent=2)+"\n").encode()
        buffer = io.BytesIO()
        with ZipFile(buffer, "w") as archive:
            for name in sorted(entries):
                write_repro_zip_entry(archive, name, entries[name], mode=0o755 if name in executable else 0o644)
                # Archive Utility and ditto use the Unix file type when restoring executable mode.
                archive.getinfo(name).external_attr |= stat.S_IFREG << 16
        return buffer.getvalue()


def build_creator_kit(folder, source=ROOT, *, mac_runtime=None):
    folder = Path(folder).absolute()
    verify_no_symlink_ancestors(folder)
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / (MAC_KIT if mac_runtime is not None else KIT)
    payload = assemble(source, mac_runtime=mac_runtime)
    result = dict(version=VERSION, kit=str(target), sha256=hashlib.sha256(payload).hexdigest())
    if sys.platform == "darwin":
        from scripts.creator_signing_plan import plan
        report = plan(payload, VERSION, verify_local=True)
        result["mac_preflight"] = {k: report[k] for k in
                                   ("local_signatures", "signing_steps", "executor_steps", "exceeds_single_plan_limit", "release_ready")}
        result["mac_preflight"]["batch_sizes"] = [b["executor_steps"] for b in report["signing_batches"]]
    if os.path.lexists(target):
        info = target.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or target.read_bytes() != payload:
            raise FileExistsError("Use a new output folder for a different build")
    else:
        with target.open("xb") as stream:
            stream.write(payload)
    return result
