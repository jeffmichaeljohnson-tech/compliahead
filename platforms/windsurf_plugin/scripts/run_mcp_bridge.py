#!/usr/bin/env python3
"""
Portable stdio MCP bridge for the CompliAhead Windsurf (Cascade) plugin (`scripts/run_mcp_bridge.py`).

The bridge always runs isolated: started without `-I`, it re-runs itself with `-I`, so it looks for the server on exactly the
`sys.path` the `-I` server will get. The chosen server replaces this process (POSIX) or runs as a child sharing its stdio:
1. A full repository checkout: this file at `<root>/platforms/windsurf_plugin/scripts/`, or `COMPLIAHEAD_ROOT` /
   `COMPLIAHEAD_WORKSPACE_ROOT` naming a checkout whose `mcp/compliahead_mcp_server.py` is a single-link regular file.
   A workspace variable that names a symlink, a symlinked `mcp/` folder and a symlinked or hardlinked server are refused.
2. A `compliahead` wheel importable by this interpreter: `python3 -I -m compliahead_mcp.compliahead_mcp_server`.
3. Neither: one JSON remediation line on stderr (standalone Studio port 8432) and exit code 2. Fail-closed.
"""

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


class BridgeRefusal(Exception):
    """Fail-closed refusal carrying a stable machine-readable code."""


def _checkout_server(root: Path) -> Path | None:
    """`root/mcp/compliahead_mcp_server.py`, `None` if absent; refused if it is linked or not regular, or `root`/`mcp/` is a symlink."""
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
    """First workspace variable naming a checkout. Any set variable that names a symlink is refused, whatever its position.

    Paths are made absolute and `..` is removed first, so `<symlink>/mcp/..` is seen as `<symlink>`.
    """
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


def _wheel_installed() -> bool:
    """True when `compliahead_mcp` (the wheel's name for `mcp/`) holds the server; inspects without importing it."""
    try:
        spec = importlib.util.find_spec(WHEEL_PACKAGE)
    except (ImportError, ValueError):
        return False
    return any((Path(loc) / SERVER_REL[1]).is_file() for loc in ((spec.submodule_search_locations or []) if spec else []))


def resolve_server_command(argv: list[str]) -> list[str]:
    """Child argv for the first usable server (checkout, then wheel); raises `BridgeRefusal` when there is none."""
    env_server = _env_checkout_server()
    server = _layout_checkout_server() or env_server
    if server is not None:
        return [sys.executable, "-I", str(server), *argv]
    if _wheel_installed():
        return [sys.executable, "-I", "-m", WHEEL_MODULE, *argv]
    raise BridgeRefusal("COMPLIAHEAD_RUNTIME_NOT_FOUND")


def remediation(code: str) -> dict[str, object]:
    """Deterministic remediation document written to stderr on refusal."""
    return {
        "bridge": f"platforms/{PLUGIN_DIR}/scripts/run_mcp_bridge.py",
        "error": code,
        "interpreter": sys.executable,
        "options": [
            "make the compliahead wheel importable by this interpreter, or set the MCP command to a python3 that has it "
            "(pipx installs into its own virtual environment)",
            f"standalone Studio: compliahead ui --port {STUDIO_PORT} ({STUDIO_URL})",
            "set COMPLIAHEAD_WORKSPACE_ROOT to a CompliAhead checkout (regular files, no symlinks or hardlinks)",
            f"use the compliahead-remote server: {REMOTE_URL}",
        ],
        "status": "REFUSED",
        "studio_url": STUDIO_URL,
    }


def _hand_over(cmd: list[str]) -> int:
    """Replace this process with `cmd` on POSIX (signals and the exit code reach the server directly); else wait for it."""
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
