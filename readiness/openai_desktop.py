"""Isolated local MCP entry point for the desktop directory package."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
PROJECT_KEYS = ("COMPLIAHEAD_WORKSPACE_ROOT", "COMPLIAHEAD_ROOT", "NOMOS_WORKSPACE_ROOT")
GUIDANCE = ("Open a configured CompliAhead project in your desktop workspace or set "
            "COMPLIAHEAD_WORKSPACE_ROOT to its absolute path and reconnect.")


def workspace():
    """Only the host chooses the project. A bad explicit selection never falls back to cwd."""
    from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors
    try:
        choices = {os.environ[k] for k in PROJECT_KEYS if k in os.environ}
        if len(choices) > 1:
            return None
        path = Path(next(iter(choices))) if choices else Path.cwd()
        if not path.is_absolute() or ".." in path.parts:
            return None
        verify_no_symlink_ancestors(path)
        path = path.resolve(strict=True)
        package = ROOT.parent
        if (not path.is_dir() or path == Path.home().resolve() or path == path.parent
                or path.is_relative_to(package) or package.is_relative_to(path)):
            return None
        for folder in (".nomos42_data", ".compliahead_data", "governance"):
            verify_no_symlink_ancestors(path / folder)
        if not choices and not any((path / name).is_dir() for name in (".nomos42_data", ".compliahead_data")):
            return None
        return path
    except (OSError, RuntimeError, ValueError):
        return None


def _unique(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError("Duplicate request property")
    return obj


def _error(req_id, code, message):
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _valid_argument(spec, value):
    kinds = spec.get("type")
    kinds = kinds if isinstance(kinds, list) else [kinds]
    kind = {str: "string", bool: "boolean", dict: "object"}.get(type(value))
    return kind in kinds and (kind != "string" or len(value) <= spec.get("maxLength", 1048576))


def dispatch(server, request, project):
    if not isinstance(request, dict):
        return _error(None, -32600, "Invalid request")
    method = request.get("method")
    if method == "tools/call":
        if type(request.get("id")) not in (int, str) or request.get("jsonrpc") != "2.0":
            return _error(None, -32600, "Tool calls require a JSON-RPC request ID")
        params = request.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        spec = next((t for t in server.MCP_TOOLS_SPEC if t["name"] == name), None)
        if spec is None:
            return _error(request.get("id"), -32602, "Unknown tool")
        args = params.get("arguments", {})
        schema = spec["inputSchema"]
        if (not isinstance(args, dict) or not set(schema.get("required", ())) <= args.keys()
                or any(k not in schema["properties"] or
                       not _valid_argument(schema["properties"][k], v)
                       for k, v in args.items())):
            return _error(request.get("id"), -32602, "Check tool arguments")
        if project is None or workspace() != project or not os.path.samestat(project.stat(), os.stat(".")):
            return _error(request.get("id"), -32000, GUIDANCE)
    reply = server.handle_jsonrpc_request(request, project or ROOT)
    if method == "initialize" and reply and "result" in reply:
        reply["result"]["instructions"] = (GUIDANCE if project is None else
            "Use the selected local project. Ask before restoring files or applying staged fixes.")
    if method == "tools/list" and reply and "result" in reply:
        # Either action can replace existing project files when requested.
        for tool in reply["result"]["tools"]:
            if tool["name"] in ("compliahead_status", "compliahead_autopilot_binder"):
                tool["annotations"]["destructiveHint"] = True
    return reply


def main():
    if sys.version_info < (3, 11) or not sys.flags.isolated or not sys.flags.no_site:
        sys.exit("Use Python 3.11 or newer with -I -B -S.")
    os.umask(0o077)
    sys.path.insert(0, str(ROOT))
    from bootstrap.runtime_status import installation
    from compliahead_mcp import nomos_mcp_server as server
    if installation()[0] != "available" or Path(server.__file__).resolve().parents[1] != ROOT:
        sys.exit("Check the CompliAhead desktop installation.")
    project = workspace()
    if project is not None:
        os.chdir(project)
    for line in server.iter_bounded_stdio_lines(sys.stdin.buffer):
        if line is not None and not line.strip():
            continue
        try:
            request = json.loads(line.decode("utf-8"), object_pairs_hook=_unique) if line is not None else None
            reply = dispatch(server, request, project)
        except (ValueError, RecursionError):
            reply = _error(None, -32700, "Invalid JSON")
        except OSError:
            reply = _error(None, -32000, GUIDANCE)
        if reply is not None:
            print(json.dumps(reply), flush=True)


if __name__ == "__main__":
    main()
