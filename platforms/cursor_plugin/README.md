# CompliAhead for Cursor

Local ISO/IEC 42001, EU AI Act, GDPR, NIST AI RMF and C2PA compliance gap checks and a publish-readiness gate, as a Cursor marketplace plugin, an MCP install deeplink and an Open VSX `.vsix` extension.

## Contents

| Path | Purpose |
| --- | --- |
| `.cursor-plugin/plugin.json` | Plugin manifest (`name: compliahead`, `version: 23.0.1`, `mcpServers: ./.mcp.json`) |
| `.mcp.json` | Local stdio server (`python3 -I scripts/run_mcp_bridge.py`) and remote Streamable HTTP server (`https://compliahead.org/mcp`) |
| `scripts/run_mcp_bridge.py` | Portable stdio MCP bridge: starts the server from a checkout or the installed `compliahead` wheel (see below) |
| `rules/compliahead-governance.mdc` | Always-on rule: ZERO REMARKS, `F57` epistemic separation, protected paths |
| `skills/ai-governance-architect/SKILL.md` | Agent skill for compliance checks and the publish gate |
| `deeplink.json` | `cursor://` MCP install links for the remote and local servers |

## Local MCP server

`.mcp.json` starts `python3 -I scripts/run_mcp_bridge.py`. The path is relative to the directory the client starts the server in; if that is not this plugin folder, use the bridge's absolute path. Started without `-I`, the bridge re-runs itself with `-I`. It picks the server in this order:

1. A CompliAhead checkout: the repository that contains this plugin, or `COMPLIAHEAD_ROOT` / `COMPLIAHEAD_WORKSPACE_ROOT` naming one. It runs `python3 -I mcp/compliahead_mcp_server.py` from that checkout. A variable that names a symlink, a symlinked `mcp/` folder, and a symlinked or hardlinked server file are refused.
2. A `compliahead` wheel importable by the `python3` that runs the bridge: it runs `python3 -I -m compliahead_mcp.compliahead_mcp_server`. pipx installs into its own virtual environment, which another `python3` cannot import from; with a pipx install, set `command` in `.mcp.json` to the `python3` inside that environment.
3. Neither: the bridge exits with code `2` and writes one JSON line to stderr listing the options, including the standalone Studio (`compliahead ui --port 8432`, `http://localhost:8432/`) and the `compliahead-remote` server.

## Option 1: MCP install deeplink

Open the `deeplink` value from `deeplink.json` in a browser or terminal (`open "<uri>"` on macOS). Cursor asks for confirmation before adding the server.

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

Output: `.nomos42_data/dist/compliahead-cursor-plugin-23.0.1.zip`.

## Option 3: Open VSX `.vsix`

Cursor installs VS Code extensions from Open VSX. The same build writes `.nomos42_data/dist/compliahead-vscode-23.0.1.vsix`. Install it from the Extensions view (`Install from VSIX...`) or from the command line:

```bash
cursor --install-extension .nomos42_data/dist/compliahead-vscode-23.0.1.vsix
```

## Verification

```bash
python3 -I ./compliahead brand-sync --check
```
