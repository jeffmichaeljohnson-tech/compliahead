#!/usr/bin/env python3
"""
Portable Socketless Stdio MCP Bridge for OpenAI ChatGPT & Codex Agent Plugins 1.0.

Resolves the CompliAhead MCP server whether invoked inside a source repository checkout
(`platforms/codex_plugin/scripts/run_mcp_bridge.py`) or from an installed package wheel.
"""

from __future__ import annotations

import importlib
import importlib.util
import json
import os
import sys
from pathlib import Path
from typing import Any, BinaryIO, Iterator

inferred_anger_or_yelling: bool = False
MAX_STDIO_LINE_BYTES = 1_048_576
EXPECTED_VERSION = "23.16.2"


_SERVER_FILES: tuple[str, ...] = ("compliahead_mcp_server.py", "nomos_mcp_server.py")


def _locate_server_module(package_names: tuple[str, ...] = ("mcp", "compliahead_mcp")) -> str | None:
    """Dotted name of this project's MCP server, or `None` when only this standalone bridge is installed.

    `find_spec` on a top-level name inspects without running code, so the unrelated `mcp` SDK is never imported. A
    package only counts when it holds one of our server files; an import error inside the server is then raised as is.
    """
    for pkg in package_names:
        spec = importlib.util.find_spec(pkg)
        for loc in (spec.submodule_search_locations or []) if spec else []:
            for name in _SERVER_FILES:
                if (Path(loc) / name).is_file():
                    return f"{pkg}.{name.removesuffix('.py')}"
    return None


def _has_server(base: Path) -> bool:
    return any((base / "mcp" / name).is_file() for name in _SERVER_FILES)


def _locate_repo_root() -> Path | None:
    here = Path(__file__).resolve()
    for anc in here.parents:
        if _has_server(anc) and not (anc / "mcp").is_symlink():
            return anc
    for env_key in ("COMPLIAHEAD_ROOT", "COMPLIAHEAD_WORKSPACE_ROOT", "NOMOS_WORKSPACE_ROOT"):
        raw = os.environ.get(env_key, "").strip()
        if raw and "\x00" not in raw:
            cand = Path(raw)
            if _has_server(cand) and not cand.is_symlink():
                return cand.resolve()
    return None


def _iter_bounded_lines(stream: BinaryIO) -> Iterator[bytes | None]:
    while True:
        chunk = stream.readline(MAX_STDIO_LINE_BYTES + 1)
        if not chunk:
            return
        if len(chunk) > MAX_STDIO_LINE_BYTES and not chunk.endswith(b"\n"):
            while chunk and not chunk.endswith(b"\n"):
                chunk = stream.readline(65_536)
            yield None
            continue
        yield chunk


def _fallback_response(req: Any, reason: str = "missing") -> dict[str, Any] | None:
    if not isinstance(req, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
    method, req_id = str(req.get("method", "")), req.get("id")
    if method.startswith("notifications/"):
        return None
    if method == "initialize":
        result: dict[str, Any] = {
            "protocolVersion": "2025-03-26",
            "capabilities": {"tools": {}},
            "instructions": f"Local runtime {reason}. No MCP checks are available. Install CompliAhead {EXPECTED_VERSION} "
                            "in the Python environment used by the plugin, reconnect and run compliahead_readiness_status. "
                            "For standalone Studio use compliahead ui --port 8432. A separate pipx environment does not connect the editor.",
            "serverInfo": {"name": "compliahead-autopilot", "version": EXPECTED_VERSION},
        }
    elif method == "tools/list":
        result = {"tools": []}
    elif method == "ping":
        result = {}
    else:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _serve_standalone_fallback(stream: BinaryIO, out: Any, reason: str = "missing") -> int:
    for line in _iter_bounded_lines(stream):
        if line is None:
            resp: dict[str, Any] | None = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Request line exceeds 1 MiB"}}
        elif not line.strip():
            continue
        else:
            try:
                resp = _fallback_response(json.loads(line), reason)
            except ValueError:
                resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        if resp is not None:
            out.write(json.dumps(resp) + "\n")
            out.flush()
    return 0


def main() -> int:
    while sys.path and sys.path[0] in ("", "."):
        sys.path.pop(0)
    os.umask(0o077)

    repo = _locate_repo_root()
    if repo is not None and str(repo) not in sys.path:
        sys.path.insert(0, str(repo))

    module_name = _locate_server_module()
    if module_name is None:
        return _serve_standalone_fallback(sys.stdin.buffer, sys.stdout)
    try:
        runtime = importlib.import_module("bootstrap.runtime_status")
        state, version = runtime.installation()
        if state != "available" or version != EXPECTED_VERSION:
            reason = "version mismatch" if state == "available" else state
            return _serve_standalone_fallback(sys.stdin.buffer, sys.stdout, reason)
        server = importlib.import_module(module_name)
        if Path(server.__file__).resolve().parents[1] != runtime.ROOT:
            return _serve_standalone_fallback(sys.stdin.buffer, sys.stdout, "installation mismatch")
    except (ImportError, AttributeError, OSError, ValueError, SyntaxError):
        return _serve_standalone_fallback(sys.stdin.buffer, sys.stdout, "incomplete")
    os.environ["COMPLIAHEAD_BRIDGE_NAME"] = "codex"
    return int(server.main())


if __name__ == "__main__":
    raise SystemExit(main())
