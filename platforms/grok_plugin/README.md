# CompliAhead for xAI Grok Build

Local ISO/IEC 42001, EU AI Act, GDPR, NIST AI RMF and C2PA compliance gap checks, plus a fail-closed pre-tool and publish gate, packaged as a Grok Build plugin.

## Contents

| Path | Purpose |
| --- | --- |
| `plugin.json`, `.grok-plugin/plugin.json` | Plugin manifest (`name: compliahead`, `version: 23.0.2`, `mcpServers: ./.mcp.json`) |
| `.mcp.json` | Local stdio server (`python3 -I scripts/run_mcp_bridge.py`) and remote Streamable HTTP server (`https://compliahead.org/mcp`) |
| `hooks/hooks.json` | Lifecycle hooks; each runs `python3 -I "${GROK_PLUGIN_ROOT:-.}/scripts/hook_runner.py" <phase>` |
| `scripts/hook_runner.py` | Hook runner. It delegates to `platforms/codex_plugin/scripts/hook_runner.py`, or to `scripts/hooks/pre_tool_gate.py` and `scripts/hooks/stop_gate.py` |
| `scripts/run_mcp_bridge.py` | Portable stdio MCP bridge: starts the server from a checkout or the installed `compliahead` wheel (see below) |
| `skills/ai-governance-architect/SKILL.md` | Agent skill for compliance checks and the publish gate |

## Local MCP server

`.mcp.json` starts `python3 -I scripts/run_mcp_bridge.py`. The path is relative to the directory the client starts the server in; if that is not this plugin folder, use the bridge's absolute path. Started without `-I`, the bridge re-runs itself with `-I`. It picks the server in this order:

1. A CompliAhead checkout: the repository that contains this plugin, or `COMPLIAHEAD_ROOT` / `COMPLIAHEAD_WORKSPACE_ROOT` naming one. It runs `python3 -I mcp/compliahead_mcp_server.py` from that checkout. A variable that names a symlink, a symlinked `mcp/` folder, and a symlinked or hardlinked server file are refused.
2. A `compliahead` wheel importable by the `python3` that runs the bridge: it runs `python3 -I -m compliahead_mcp.compliahead_mcp_server`. pipx installs into its own virtual environment, which another `python3` cannot import from; with a pipx install, set `command` in `.mcp.json` to the `python3` inside that environment.
3. Neither: the bridge exits with code `2` and writes one JSON line to stderr listing the options, including the standalone Studio (`compliahead ui --port 8432`, `http://localhost:8432/`) and the `compliahead-remote` server.

## Install pinned to a commit

Install from an immutable 40-character git commit SHA, never from a branch or tag name. A branch or tag can be moved after review, and a commit SHA cannot.

```bash
grok plugin install github:jeffmichaeljohnson-tech/compliahead@<40-char-commit-sha>
```

Resolve the SHA from a reviewed checkout and confirm it is exactly 40 lowercase hex characters before installing:

```bash
git rev-parse HEAD
```

Short SHAs, branch names (`@main`) and tags (`@v23.0.2`) are not accepted by this project's install guidance.

## Hook behaviour

- `pre-tool` is fail-closed. Malformed, oversized or empty stdin, a missing CompliAhead runtime, an unreadable delegate response and any internal error all return exit code `2` with `"decision": "block"`.
- Writes to protected paths (`governance/CORE-VALUES-MASTER.md`, `engine/`, `scripts/hooks/`, `nomos`, `.mcp.json`, `.git/hooks/`, any `SKILL.md` or `hooks.json`) are blocked until a human approves a step-up ticket (`./nomos approve <ticket_id>`).
- `session-start`, `prompt-submit`, `post-tool` and `stop` never block tool use when the runtime is absent; they report `STANDALONE_PLUGIN_AWAITING_LOCAL_RUNTIME`.
- Every hook runs Python in isolated mode (`-I`). No hook uses inline `-c`/`-e` code, package runners, downloads or decoders.

## `.grok/config.toml` hygiene

- Commit only project-level settings. Keep API keys and tokens in environment variables or the OS keychain, never in `config.toml`.
- Reference this plugin only by a pinned 40-character commit SHA.
- Do not add MCP or hook commands that fetch and run remote code (`curl`, `wget`, `npx`, `uvx`, `bunx`, `base64 -d`) or run inline interpreter code (`-c`, `-e`).
- Keep `config.toml` a regular file: no symlinks or hardlinks (`RF-SEC-02`).
- Re-run `python3 -I ./compliahead brand-sync --check` after editing plugin manifests.

## Build the plugin archive

```bash
python3 -I ./compliahead dist
```

The archive is written to `.nomos42_data/dist/compliahead-grok-plugin-23.0.2.zip`.


Conformity: NOT CLAIMED.
