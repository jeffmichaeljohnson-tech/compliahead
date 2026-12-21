# CompliAhead for Windsurf (Cascade)

Local ISO/IEC 42001, EU AI Act, GDPR, NIST AI RMF and C2PA compliance gap checks for Windsurf Cascade.

## Contents

| Path | Purpose |
| --- | --- |
| `plugin.json`, `.windsurf-plugin/plugin.json` | Plugin manifest (identical copies, checked by `./compliahead brand-sync --check`) |
| `.mcp.json` | Local stdio server in the creator ZIP |
| `scripts/run_mcp_bridge.py` | Portable stdio MCP bridge: starts the server from a checkout or the installed `compliahead` wheel (see below) |
| `rules/compliahead-governance.md` | Always-on Cascade rule with the workspace governance constraints |
| `workflows/compliance-check.md` | `/compliance-check` Cascade workflow: readiness, content scan, publish gate |

This package ships no `SKILL.md` and no `hooks.json`; both names are WORM-protected in this repository.

## Install

Copy `rules/compliahead-governance.md` to `.windsurf/rules/` and `workflows/compliance-check.md` to
`.windsurf/workflows/` in the target workspace, and add the `compliahead` server from `.mcp.json` to the
Windsurf MCP configuration. The stdio server runs from a CompliAhead checkout or an installed `compliahead` wheel (see below).

## Local MCP server

The creator ZIP configures only the local bridge. Source checkouts can also include a separate hosted connection at `https://compliahead.org/mcp`. Using that service sends the selected inputs to it. Your editor may also send tool inputs and results to a provider. Review the [privacy notice](https://compliahead.org/privacy) and [terms](https://compliahead.org/terms) before connecting.

Run `python3 -I scripts/run_mcp_bridge.py` from the plugin directory. If your editor starts elsewhere, give it the absolute path to the bridge. Use Python 3.11 or later with the matching CompliAhead 23.16.2 runtime.

1. The bridge first looks for the checkout containing this plugin or a checkout selected with `COMPLIAHEAD_WORKSPACE_ROOT`. It starts `python3 -I mcp/compliahead_mcp_server.py` there.
2. Otherwise it looks for the installed wheel and starts `python3 -I -m compliahead_mcp.compliahead_mcp_server`. If you used pipx or a virtual environment, set the editor’s server command to that environment’s Python executable.
3. An absent or mismatched runtime can cause the bridge to exit with code 2. Check the interpreter and version in the error, reconnect the editor and run `compliahead_readiness_status`. To open Studio separately, run `compliahead ui --port 8432` and visit `http://localhost:8432/`.

## Data handling

The stdio server runs locally. Conformity: NOT CLAIMED.
