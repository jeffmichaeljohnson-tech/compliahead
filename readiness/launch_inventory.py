"""Read-only source and release comparison for the first CompliAhead launch fixture."""
import argparse
import ast
from dataclasses import asdict, dataclass
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
from stat import S_IFMT, S_IFREG
import sys
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


VERSION = "23.16.2"
ORIGINAL_VERSION = "23.0.2"
ARCHIVE_SHA256 = "0ac02e5ddf3b2b78b33a6dcb2cd082bd35f6f230dc49280dff46b984cef897d1"
CANDIDATE_SHA256 = "6aa4165723952ab36a348a18703cc98a3a536c8dde9eb897cbd0a5e634af45e1"
EDITOR_KIT_SHA256 = "25f511bb7a261737c61bd2f81fa2d054b570b79c23b5270a4dc4de34106fcaa8"
ORIGINAL_HOOK_SHA256 = "da2e8760b346ba8563567ffb192eab84d658e32b01c13388c67e587f4a1ad623"
ORIGINAL_BRIDGE_SHA256 = "e85897071785419cc9f0dc4b9e9b28496a4a21892c4d98ef82b746241b0ff1d7"
PLUGIN = Path("platforms/codex_plugin")
NOTICES = ("LICENSE", "THIRD_PARTY_NOTICES.md")
ENTRIES = (
    ".app.json", ".codex-plugin/hooks.json", ".codex-plugin/plugin.json",
    ".mcp.json", "assets/icon-composer-dark.png", "assets/icon-composer.png",
    "assets/logo.png", "hooks/hooks.json", "marketplace.json", "mcp.json",
    "plugin.json", "scripts/hook_runner.py", "scripts/run_mcp_bridge.py",
    "skills/activate-24x7-autopilot/SKILL.md", *NOTICES,
)
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.build_mcpb_bundle import collect_clean_runtime_files


def source_path(name: str) -> Path:
    return Path(name) if name in NOTICES else PLUGIN / name


@dataclass(frozen=True)
class Member:
    path: str
    source: str
    size: int
    digest: str


def _source(root: Path, rel: Path) -> bytes:
    candidate = root
    for part in rel.parts:
        candidate = candidate / part
        if candidate.is_symlink():
            raise ValueError(f"Linked path: {rel}")
    if not candidate.is_file() or candidate.stat().st_nlink != 1:
        raise ValueError(f"Expected a regular source file: {rel}")
    with candidate.open("rb") as handle:
        data = handle.read(1_048_577)
    if len(data) > 1_048_576:
        raise ValueError(f"Unexpected source size: {rel}")
    return data


def inventory(blob: bytes, root: Path) -> tuple[Member, ...]:
    if len(blob) > 2_097_152:
        raise ValueError("Unexpected archive size")
    digest = sha256(blob).hexdigest()
    root = root.resolve()
    candidates = collect_clean_runtime_files(root, (PLUGIN.as_posix(),))
    if {p.relative_to(root) for p in candidates} != {PLUGIN / n for n in ENTRIES if n not in NOTICES}:
        raise ValueError("Packager input set changed")
    members = []
    with ZipFile(BytesIO(blob)) as archive:
        editor_kit = digest == EDITOR_KIT_SHA256
        expected_entries = tuple(n for n in ENTRIES if n != "marketplace.json") if editor_kit else ENTRIES
        if tuple(archive.namelist()) != expected_entries:
            raise ValueError("Unexpected archive entries or ordering")
        for item in archive.infolist():
            name = item.filename
            rel = source_path(name)
            if S_IFMT(item.external_attr >> 16) not in (0, S_IFREG) or item.flag_bits & 1:
                raise ValueError(f"Unexpected member type: {name}")
            expected = _source(root, rel)
            if editor_kit:
                from scripts.build_creator_release import creator_plugin_payload
                expected = creator_plugin_payload(rel.as_posix(), expected)
            released = {"scripts/hook_runner.py": ORIGINAL_HOOK_SHA256, "scripts/run_mcp_bridge.py": ORIGINAL_BRIDGE_SHA256}
            if name in released and digest == ARCHIVE_SHA256:
                expected = archive.read(item)
                if sha256(expected).hexdigest() != released[name]:
                    raise ValueError("Released script mismatch")
            if digest == ARCHIVE_SHA256 and name in ("plugin.json", ".codex-plugin/plugin.json"):
                # Restore only the original version for the pinned historical ZIP.
                expected = expected.replace(VERSION.encode(), ORIGINAL_VERSION.encode())
            if item.file_size != len(expected) or archive.read(item) != expected:
                raise ValueError(f"Source mismatch: {name}")
            if name in ("plugin.json", ".codex-plugin/plugin.json"):
                if json.loads(expected)["version"] != (ORIGINAL_VERSION if digest == ARCHIVE_SHA256 else VERSION):
                    raise ValueError("Version mismatch")
            members.append(Member(name, rel.as_posix(), len(expected), sha256(expected).hexdigest()))
    if digest not in (ARCHIVE_SHA256, CANDIDATE_SHA256, EDITOR_KIT_SHA256):
        raise ValueError("Release digest mismatch")
    return tuple(members)


def reproduce(root: Path) -> bytes:
    """Rebuild the current candidate entries in memory with the existing packager's metadata."""
    out = BytesIO()
    with ZipFile(out, "w") as archive:
        for name in ENTRIES:
            rel = source_path(name)
            meta = ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            meta.create_system = 3  # Match the canonical release writer on every host.
            meta.compress_type = ZIP_DEFLATED
            meta.external_attr = (0o755 if name.startswith("scripts/") else 0o644) << 16
            archive.writestr(meta, _source(root, rel))
    return out.getvalue()


def describe(blob: bytes, root: Path) -> dict:
    """Map released bytes to source, including dependencies outside the ZIP."""
    members = inventory(blob, root)
    digest = sha256(blob).hexdigest()
    state = {ARCHIVE_SHA256: "released", CANDIDATE_SHA256: "local_candidate",
             EDITOR_KIT_SHA256: "editor_kit"}[digest]
    tool_source = "mcp/nomos_mcp_server.py"
    tree = ast.parse(_source(root, Path(tool_source)))
    spec = next(node.value for node in tree.body if isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name) and node.target.id == "MCP_TOOLS_SPEC")
    tools = [next(ast.literal_eval(value) for key, value in zip(entry.keys, entry.values)
                  if isinstance(key, ast.Constant) and key.value == "name") for entry in spec.elts]
    if not tools or len(set(tools)) != len(tools):
        raise ValueError("Missing or duplicate runtime tool names")
    with ZipFile(BytesIO(blob)) as archive:
        hooks = json.loads(archive.read("hooks/hooks.json"))
        servers = json.loads(archive.read("mcp.json"))["mcpServers"]
        apps = json.loads(archive.read(".app.json"))["apps"]
    return {
        "version": ORIGINAL_VERSION if state == "released" else VERSION,
        "sha256": digest,
        "source_state": state,
        "members": [asdict(member) for member in members],
        "builder": ("scripts/creator_distribution.py:build_packages" if state == "editor_kit"
                    else "scripts/build_extension_archives.py:build_openai_plugin_archive"),
        "hook_events": {event: "scripts/hook_runner.py" for event in hooks},
        "bridge": {name: server["args"][-1] for name, server in servers.items()},
        "app_references": sorted(apps),
        "external_runtime": {
            "tool_definitions": {name: tool_source for name in tools},
            "setup": "apps/command_center/onboarding_routes.py",
            "service": "apps/autopilot/os_service.py",
            "worker": "apps/autopilot/binder_organizer.py",
        },
    }


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="Pinned OpenAI release, candidate or local editor ZIP")
    with parser.parse_args().archive.open("rb") as handle:
        report = describe(handle.read(2_097_153), ROOT)
    print(json.dumps(report, indent=2, sort_keys=True))
