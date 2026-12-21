#!/usr/bin/env python3
"""Isolated CompliAhead Windsurf stdio bridge. Prefer checkout, then installed wheel."""
from __future__ import annotations

import importlib.util, json, os, stat, subprocess, sys
from pathlib import Path

inferred_anger_or_yelling: bool = False

PLUGIN_DIR = "windsurf_plugin"
SERVER_REL: tuple[str, str] = ("mcp", "compliahead_mcp_server.py")
WHEEL_PACKAGE = "compliahead_mcp"
WHEEL_MODULE = "compliahead_mcp.compliahead_mcp_server"
# The order `mcp/nomos_mcp_server.py` reads them in, so the server started and the workspace it scans agree.
ENV_KEYS: tuple[str, ...] = ("COMPLIAHEAD_ROOT", "COMPLIAHEAD_WORKSPACE_ROOT", "NOMOS_WORKSPACE_ROOT")
STUDIO_PORT = 8432
STUDIO_URL = f"http://localhost:{STUDIO_PORT}/"
REMOTE_URL = "https://compliahead.org/mcp"
EXIT_REFUSED = 2
EXPECTED_VERSION = "23.16.2"


class BridgeRefusal(Exception):
    """Fail-closed refusal carrying a stable machine-readable code."""

def _checkout_server(root: Path) -> Path | None:
    server = root.joinpath(*SERVER_REL)
    if not os.path.lexists(server):
        return None
    try:
        if any(stat.S_ISLNK(os.lstat(p).st_mode) for p in (root, server.parent)):
            raise BridgeRefusal("WORKSPACE_CHECKOUT_SYMLINK")
        st = os.lstat(server)
    except OSError as exc:
        raise BridgeRefusal(f"WORKSPACE_CHECKOUT_UNREADABLE:{type(exc).__name__}") from None
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise BridgeRefusal("WORKSPACE_SERVER_NOT_REGULAR_FILE")
    return server

def _env_checkout_server() -> Path | None:
    named = [(key, Path(os.path.abspath(raw))) for key in ENV_KEYS if (raw := os.environ.get(key, "").strip())]
    for key, cand in named:
        if cand.is_symlink():
            raise BridgeRefusal(f"WORKSPACE_ROOT_IS_SYMLINK:{key}")
    for _key, cand in named:
        if cand.is_dir() and (server := _checkout_server(cand)) is not None:
            return server
    return None

def _layout_checkout_server() -> Path | None:
    """The server of the checkout that contains this file, when it sits at `<root>/platforms/<plugin>/scripts/`."""
    here = Path(__file__).resolve()
    if len(here.parents) < 4 or here.parents[1].name != PLUGIN_DIR or here.parents[2].name != "platforms":
        return None
    return _checkout_server(here.parents[3])

def _check_install(folder: Path) -> None:
    """Check package metadata and required files before starting the runtime."""
    root = folder.parent
    tokens = root / "governance/brand_tokens.json"
    try:
        if tokens.parent.is_symlink() or tokens.is_symlink() or not tokens.is_file() or tokens.stat().st_size > 131072:
            raise BridgeRefusal("COMPLIAHEAD_RUNTIME_VERSION_UNKNOWN")
        version = json.loads(tokens.read_bytes()).get("version")
    except (OSError, ValueError, AttributeError, RecursionError):
        raise BridgeRefusal("COMPLIAHEAD_RUNTIME_VERSION_UNKNOWN") from None
    if version != EXPECTED_VERSION:
        raise BridgeRefusal("COMPLIAHEAD_RUNTIME_VERSION_MISMATCH")
    for name in (folder.name + "/nomos_mcp_server.py", "bootstrap/runtime_status.py", "bootstrap/final_export.py", "bootstrap/release_decision.py",
                 "bootstrap/publish_gate.py", "apps/autopilot/media_index.py", "apps/autopilot/binder_organizer.py",
                 "bootstrap/editor_status.py", "bootstrap/runtime_setup.py", "apps/autopilot/media_cache.py"):
        path = root / name
        if path.parent.is_symlink() or path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1:
            raise BridgeRefusal("COMPLIAHEAD_RUNTIME_INCOMPLETE")

def _wheel_installed() -> bool:
    try:
        spec = importlib.util.find_spec(WHEEL_PACKAGE)
    except (ImportError, ValueError):
        return False
    for loc in (spec.submodule_search_locations or []) if spec else []:
        folder = Path(loc)
        if (folder / SERVER_REL[1]).is_file():
            _check_install(folder)
            return True
    return False

def resolve_server_command(argv: list[str]) -> list[str]:
    """Child argv for the first usable server (checkout, then wheel); raises `BridgeRefusal` when there is none."""
    env_server = _env_checkout_server()
    server = _layout_checkout_server() or env_server
    if server is not None:
        root = server.parent.parent
        # Independent single-file stdio adapters have no CompliAhead distribution metadata.
        if (root / "bootstrap").exists() or (root / "governance").exists() or (server.parent / "nomos_mcp_server.py").exists():
            _check_install(server.parent)
        return [sys.executable, "-I", str(server), *argv]
    if _wheel_installed():
        return [sys.executable, "-I", "-m", WHEEL_MODULE, *argv]
    raise BridgeRefusal("COMPLIAHEAD_RUNTIME_NOT_FOUND")

def remediation(code: str) -> dict[str, object]:
    return {
        "bridge": f"platforms/{PLUGIN_DIR}/scripts/run_mcp_bridge.py",
        "error": code,
        "required_version": EXPECTED_VERSION,
        "checks_available": False,
        "interpreter": sys.executable,
        "options": [
            f"Install the matching CompliAhead {EXPECTED_VERSION} runtime in the editor's Python environment. "
            "Reconnect the editor and run compliahead_readiness_status. pipx uses a separate environment.",
            f"standalone Studio: compliahead ui --port {STUDIO_PORT} ({STUDIO_URL})",
            "set COMPLIAHEAD_WORKSPACE_ROOT to a CompliAhead checkout (regular files, no symlinks or hardlinks)",
            f"use the compliahead-remote server: {REMOTE_URL}",
        ],
        "status": "REFUSED",
        "studio_url": STUDIO_URL,
    }

def _hand_over(cmd: list[str]) -> int:
    if os.name == "posix":
        os.execv(cmd[0], cmd)
    return subprocess.run(cmd, check=False).returncode

def main() -> int:
    while sys.path and sys.path[0] in ("", "."):
        sys.path.pop(0)
    os.umask(0o077)
    try:
        if not sys.flags.isolated:
            return _hand_over([sys.executable, "-I", str(Path(__file__).resolve()), *sys.argv[1:]])
        os.environ["COMPLIAHEAD_BRIDGE_NAME"] = PLUGIN_DIR.removesuffix("_plugin")
        return _hand_over(resolve_server_command(sys.argv[1:]))
    except BridgeRefusal as exc:
        code = str(exc)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # noqa: BLE001 - any other failure is refused with a code, never a traceback
        code = f"BRIDGE_INTERNAL_ERROR:{type(exc).__name__}"
    sys.stderr.write(json.dumps(remediation(code), sort_keys=True) + "\n")
    sys.stderr.flush()
    return EXIT_REFUSED

if __name__ == "__main__":
    raise SystemExit(main())
