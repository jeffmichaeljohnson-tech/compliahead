# Security Policy

## Reporting a Vulnerability
Keep reports private. Use a private repository security advisory when available. Delivery testing for `security@compliahead.org` is pending. Include the affected version, operating system and steps to reproduce with example data. Omit credentials, private project files and identifying details. Confirm receipt before sending additional material.

## Threat Model Boundaries (`Conformity: NOT CLAIMED`)
- Local hooks (`scripts/hooks/`) and the core WORM SQLite ledger mitigate accidental or unauthorized same-session AI agent edits, failing closed on malformed input or broken policy imports.
- When P-256 authority key pinning (`fim_authority_pub.json`) is enrolled with the private key kept outside the workspace (file or macOS Keychain), ledger reseals require the offline owner authority signature. Same-UID OS processes running outside hooks can still access local UID-readable files (`fim_session.key`, SQLite DB), so strong isolation assumes OS user-account separation for untrusted code.
- Remote MCP, REST gateway, and ZK relay servers should be bound to `127.0.0.1` for local use or placed behind authenticated TLS termination with explicit operator credentials when `--allow-remote` is enabled.
