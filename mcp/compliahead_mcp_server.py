#!/usr/bin/env python3
"""CompliAhead public stdio MCP entrypoint; re-exports `mcp.nomos_mcp_server` (`compliahead_mcp.*` in a wheel)."""

from __future__ import annotations

import importlib
import os
import sys
from pathlib import Path

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

inferred_anger_or_yelling: bool = False

# Imported: our own package name (`compliahead_mcp` in a wheel or editable install). Run as a file: the folder name.
_PACKAGE = __package__ or Path(__file__).resolve().parent.name
if _PACKAGE not in ("mcp", "compliahead_mcp"):
    raise ImportError(f"COMPLIAHEAD_MCP_UNKNOWN_LAYOUT:{_PACKAGE}")
_impl = importlib.import_module(f"{_PACKAGE}.nomos_mcp_server")

MAX_STDIO_LINE_BYTES = _impl.MAX_STDIO_LINE_BYTES
MCP_TOOLS_SPEC = _impl.MCP_TOOLS_SPEC
handle_jsonrpc_request = _impl.handle_jsonrpc_request
iter_bounded_stdio_lines = _impl.iter_bounded_stdio_lines
__all__ = ["MAX_STDIO_LINE_BYTES", "MCP_TOOLS_SPEC", "handle_jsonrpc_request", "iter_bounded_stdio_lines", "main"]


def main() -> int:
    os.umask(0o077)
    return int(_impl.main())


if __name__ == "__main__":
    raise SystemExit(main())
