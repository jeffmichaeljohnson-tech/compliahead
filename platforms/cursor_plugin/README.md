# CompliAhead for Cursor

Local ISO/IEC 42001, EU AI Act, GDPR, NIST AI RMF and C2PA compliance gap checks and a publish-readiness gate, as a Cursor marketplace plugin, an MCP install deeplink and an Open VSX `.vsix` extension.

## Contents

| Path | Purpose |
| --- | --- |
| `.cursor-plugin/plugin.json` | Plugin manifest (`name: compliahead`, `version: 23.16.2`, `mcpServers: ./.mcp.json`) |
| `.mcp.json` | Local stdio server in the creator ZIP |
| `scripts/run_mcp_bridge.py` | Portable stdio MCP bridge: starts the server from a checkout or the installed `compliahead` wheel (see below) |
| `rules/compliahead-governance.mdc` | Always-on rule: ZERO REMARKS, `F57` epistemic separation, protected paths |
| `skills/ai-governance-architect/SKILL.md` | Agent skill for compliance checks and the publish gate |
| `deeplink.json` | `cursor://` MCP install links for the remote and local servers |

## Local MCP server

The creator ZIP configures only the local bridge. Source checkouts can also include a separate hosted connection at `https://compliahead.org/mcp`. Using that service sends the selected inputs to it. Your editor may also send tool inputs and results to a provider. Review the [privacy notice](https://compliahead.org/privacy) and [terms](https://compliahead.org/terms) before connecting.

Run `python3 -I scripts/run_mcp_bridge.py` from the plugin directory. If your editor starts elsewhere, give it the absolute path to the bridge. Use Python 3.11 or later with the matching CompliAhead 23.16.2 runtime.

1. The bridge first looks for the checkout containing this plugin or a checkout selected with `COMPLIAHEAD_WORKSPACE_ROOT`. It starts `python3 -I mcp/compliahead_mcp_server.py` there.
2. Otherwise it looks for the installed wheel and starts `python3 -I -m compliahead_mcp.compliahead_mcp_server`. If you used pipx or a virtual environment, set the editor’s server command to that environment’s Python executable.
3. An absent or mismatched runtime can cause the bridge to exit with code 2. Check the interpreter and version in the error, reconnect the editor and run `compliahead_readiness_status`. To open Studio separately, run `compliahead ui --port 8432` and visit `http://localhost:8432/`.

## Option 1: MCP install deeplink

For the hosted service, open the `deeplink` value from `deeplink.json` in a browser or terminal (`open "<uri>"` on macOS). Cursor asks for confirmation before adding the server.

```text
cursor://anysphere.cursor-deeplink/mcp/install?name=compliahead&config=eyJ1cmwiOiJodHRwczovL2NvbXBsaWFoZWFkLm9yZy9tY3AifQ%3D%3D
```

`config` is the base64 encoding of the server's JSON configuration with sorted keys and compact separators, percent-encoded. Decode it before trusting it:

```bash
python3 -I -c "import base64,urllib.parse;print(base64.b64decode(urllib.parse.unquote('eyJ1cmwiOiJodHRwczovL2NvbXBsaWFoZWFkLm9yZy9tY3AifQ%3D%3D')))"
```

`deeplink_stdio` installs the local server from a `compliahead` wheel (`config_stdio`: `python3 -I -m compliahead_mcp.compliahead_mcp_server`). It does not depend on the folder Cursor is opened in, but the wheel must be importable by the `python3` Cursor starts (see Local MCP server). It uses the same server name, `compliahead`, as `deeplink`; install one of the two. `stdio_deeplink` (`stdio_config`) runs `python3 -I mcp/compliahead_mcp_server.py` instead; it expects Cursor to be opened at the repository root.

## Option 2: Cursor plugin bundle

Build the bundle and install the `.zip` through Cursor's plugin installer:

```bash
python3 -I ./compliahead dist
```

Output: `.nomos42_data/dist/compliahead-cursor-plugin-23.16.2.zip`.

## Option 3: Open VSX `.vsix`

Cursor installs VS Code extensions from Open VSX. The same build writes `.nomos42_data/dist/compliahead-vscode-23.16.2.vsix`. Install it from the Extensions view (`Install from VSIX...`) or from the command line:

```bash
cursor --install-extension .nomos42_data/dist/compliahead-vscode-23.16.2.vsix
```

## Verification

```bash
python3 -I ./compliahead brand-sync --check
```
