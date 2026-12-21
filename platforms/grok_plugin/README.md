# CompliAhead for xAI Grok Build

Local ISO/IEC 42001, EU AI Act, GDPR, NIST AI RMF and C2PA compliance gap checks, plus a fail-closed pre-tool and publish gate, packaged as a Grok Build plugin.

## Contents

| Path | Purpose |
| --- | --- |
| `plugin.json`, `.grok-plugin/plugin.json` | Plugin manifest (`name: compliahead`, `version: 23.16.2`, `mcpServers: ./.mcp.json`) |
| `.mcp.json` | Local stdio server in the creator ZIP |
| `hooks/hooks.json` | Lifecycle hooks; each runs `python3 -I "${GROK_PLUGIN_ROOT:-.}/scripts/hook_runner.py" <phase>` |
| `scripts/hook_runner.py` | Hook runner. It delegates to `platforms/codex_plugin/scripts/hook_runner.py`, or to `scripts/hooks/pre_tool_gate.py` and `scripts/hooks/stop_gate.py` |
| `scripts/run_mcp_bridge.py` | Portable stdio MCP bridge: starts the server from a checkout or the installed `compliahead` wheel (see below) |
| `skills/ai-governance-architect/SKILL.md` | Agent skill for compliance checks and the publish gate |

## Local MCP server

The creator ZIP configures only the local bridge. Source checkouts can also include a separate hosted connection at `https://compliahead.org/mcp`. Using that service sends the selected inputs to it. Your editor may also send tool inputs and results to a provider. Review the [privacy notice](https://compliahead.org/privacy) and [terms](https://compliahead.org/terms) before connecting.

Run `python3 -I scripts/run_mcp_bridge.py` from the plugin directory. If your editor starts elsewhere, give it the absolute path to the bridge. Use Python 3.11 or later with the matching CompliAhead 23.16.2 runtime.

1. The bridge first looks for the checkout containing this plugin or a checkout selected with `COMPLIAHEAD_WORKSPACE_ROOT`. It starts `python3 -I mcp/compliahead_mcp_server.py` there.
2. Otherwise it looks for the installed wheel and starts `python3 -I -m compliahead_mcp.compliahead_mcp_server`. If you used pipx or a virtual environment, set the editor’s server command to that environment’s Python executable.
3. An absent or mismatched runtime can cause the bridge to exit with code 2. Check the interpreter and version in the error, reconnect the editor and run `compliahead_readiness_status`. To open Studio separately, run `compliahead ui --port 8432` and visit `http://localhost:8432/`.

## Install pinned to a commit

Install from an immutable 40-character git commit SHA, never from a branch or tag name. A branch or tag can be moved after review, and a commit SHA cannot.

```bash
grok plugin install github:jeffmichaeljohnson-tech/compliahead@<40-char-commit-sha>
```

Resolve the SHA from a reviewed checkout and confirm it is exactly 40 lowercase hex characters before installing:

```bash
git rev-parse HEAD
```

Short SHAs, branch names (`@main`) and tags (such as `@v23.16.2`) are not accepted by this project's install guidance.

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

The archive is written to `.nomos42_data/dist/compliahead-grok-plugin-23.16.2.zip`.


Conformity: NOT CLAIMED.
