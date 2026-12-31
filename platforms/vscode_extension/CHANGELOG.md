# Changelog

All notable changes to the CompliAhead VS Code extension are listed here.

## 23.17.1

- Hardened error mapping (lock timeouts/I/O to 503), symlink-ancestor checks, and macOS bundle fail-closed guards.
- Browser extension MV3 hardening: non-constructible WebIDL wrappers, cross-realm brand guards, non-blocking toDataURL capture, SharedArrayBuffer-safe MSE sampling, normal-postMessage non-starvation, gecko_android 142.0, and live Studio port link updates.
- Updated legacy publish gate command alias wording (Conformity: NOT CLAIMED).

## 23.17.0

- OSS License Attribution & Notice Engine v2 with SPDX AST validation, lockfile scanning, staging watcher, and atomic notice synthesis.
- Red-team security hardening across SPDX parser, secret scanning, symlink/ancestor validation, MCP read-only alias handling, and packaging preflight.
- Unified release version across desktop, IDE, browser, and MCP registry channels (Conformity: NOT CLAIMED).

## 23.0.2

- Package locked CompliAhead v1.0 brand assets and tokens (Conformity: NOT CLAIMED).

## 23.0.0

- Chat participant `@compliahead` (`compliahead.compliance-gate`) with `gaps`, `check` and `trademark` commands; listed under the `Chat` category.
- ISO/IEC 42001, EU AI Act, GDPR, NIST AI RMF and IMDA Agentic AI diagnostics, WORM FIM status bar item and publish gate.
- Compliance Studio webview, Audit Binder and staged-fix review commands.
- CLI execution and on-save scans disabled in untrusted workspaces.
- Apache-2.0 `LICENSE` packaged inside the `.vsix`.
- `extension.vsixmanifest` lists the Marketplace assets (`Code.Manifest`, `Icons.Default`, `Content.Details`,
  `Content.Changelog`, `Content.License`), the `<Icon>` and `<License>` metadata and the `galleryBanner` branding
  (`#0B1020`, dark).
