"""Read local bridge declarations without running commands or accessing remote endpoints."""
from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlsplit

inferred_anger_or_yelling: bool = False


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate MCP field")
    return result


def _invalid_number(value):
    raise ValueError("Invalid JSON number")


def _read_manifest(manifest: Path) -> tuple[dict, dict]:
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("Missing plugin config")
    return parse_bridge_manifest(manifest.read_bytes())


def local_bridges(base: Path) -> dict:
    """Check both editor entry points when a plugin ships a second manifest."""
    config, local = _read_manifest(base / ".mcp.json")
    mirror = base / "mcp.json"
    if mirror.is_symlink() or mirror.exists():
        other, _ = _read_manifest(mirror)
        if other["mcpServers"] != config["mcpServers"]:
            raise ValueError("Conflicting plugin bridge declarations")
    return local


def _valid_env(env) -> bool:
    return isinstance(env, dict) and all(
        k and "=" not in k and "\0" not in k and isinstance(v, str) and "\0" not in v
        for k, v in env.items()
    )


def parse_bridge_manifest(payload: bytes) -> tuple[dict, dict]:
    """Validate the original JSON before any staging or remote profile removal."""
    config = json.loads(payload.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid_number)
    servers = config.get("mcpServers") if isinstance(config, dict) else None
    if not isinstance(servers, dict) or not servers:
        raise ValueError("Invalid MCP server collection")
    local = {}
    for name, server in servers.items():
        if not name.strip() or "\0" in name or not isinstance(server, dict):
            raise ValueError("Invalid MCP server entry")
        if "command" not in server:
            url = server.get("url")
            if not isinstance(url, str) or server.get("type", "http") not in ("http", "sse", "streamable-http"):
                raise ValueError("Missing server command or URL")
            remote = urlsplit(url)
            if (remote.scheme not in ("http", "https") or not remote.hostname or remote.port == 0
                    or "\\" in url or any(c.isspace() or not c.isprintable() for c in url)):
                raise ValueError("Invalid remote URL")
            continue
        args = server.get("args", [])
        if (server.get("type", "stdio") != "stdio" or "url" in server
                or not isinstance(server["command"], str) or not server["command"].strip()
                or "\0" in server["command"] or not isinstance(args, list)
                or not _valid_env(server.get("env", {}))
                or not all(isinstance(a, str) and "\0" not in a for a in args)):
            raise ValueError("Invalid stdio server")
        local[name] = server
    return config, local
