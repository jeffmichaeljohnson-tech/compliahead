# CompliAhead for Windsurf (Cascade)

Local ISO/IEC 42001, EU AI Act, GDPR, NIST AI RMF and C2PA compliance gap checks for Windsurf Cascade.

## Contents

| Path | Purpose |
| --- | --- |
| `plugin.json`, `.windsurf-plugin/plugin.json` | Plugin manifest (identical copies, checked by `./compliahead brand-sync --check`) |
| `.mcp.json` | `compliahead` stdio MCP server (`python3 -I scripts/run_mcp_bridge.py`) and the `https://compliahead.org/mcp` remote |
| `scripts/run_mcp_bridge.py` | Portable stdio MCP bridge: starts the server from a checkout or the installed `compliahead` wheel (see below) |
| `rules/compliahead-governance.md` | Always-on Cascade rule with the workspace governance constraints |
| `workflows/compliance-check.md` | `/compliance-check` Cascade workflow: readiness, content scan, publish gate |

This package ships no `SKILL.md` and no `hooks.json`; both names are WORM-protected in this repository.

## Install

Copy `rules/compliahead-governance.md` to `.windsurf/rules/` and `workflows/compliance-check.md` to
`.windsurf/workflows/` in the target workspace, and add the `compliahead` server from `.mcp.json` to the
Windsurf MCP configuration. The stdio server runs from a CompliAhead checkout or an installed `compliahead` wheel (see below).

## Local MCP server

`.mcp.json` starts `python3 -I scripts/run_mcp_bridge.py`. The path is relative to the directory the client starts the server in; if that is not this plugin folder, use the bridge's absolute path. Started without `-I`, the bridge re-runs itself with `-I`. It picks the server in this order:

1. A CompliAhead checkout: the repository that contains this plugin, or `COMPLIAHEAD_ROOT` / `COMPLIAHEAD_WORKSPACE_ROOT` naming one. It runs `python3 -I mcp/compliahead_mcp_server.py` from that checkout. A variable that names a symlink, a symlinked `mcp/` folder, and a symlinked or hardlinked server file are refused.
2. A `compliahead` wheel importable by the `python3` that runs the bridge: it runs `python3 -I -m compliahead_mcp.compliahead_mcp_server`. pipx installs into its own virtual environment, which another `python3` cannot import from; with a pipx install, set `command` in `.mcp.json` to the `python3` inside that environment.
3. Neither: the bridge exits with code `2` and writes one JSON line to stderr listing the options, including the standalone Studio (`compliahead ui --port 8432`, `http://localhost:8432/`) and the `compliahead-remote` server.

## Data handling

The stdio server runs locally. No telemetry. Conformity: NOT CLAIMED.
