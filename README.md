# CompliAhead

**Version:** `23.17.0`

CompliAhead helps solo creators and small teams review media credits, permissions and project changes before publishing. It can hold actions that pass through a configured integration. A check cannot verify ownership or control publishing outside that integration.

## Get started

CompliAhead is a free, open-source community project. Review the [Apache-2.0 license](https://www.apache.org/licenses/LICENSE-2.0), including sections 7 and 8 on warranty and liability. Back up your work before installation.

Choose a version from [GitHub Releases](https://github.com/jeffmichaeljohnson-tech/compliahead/releases) or [PyPI](https://pypi.org/project/compliahead/). This document describes the version above. Available builds can differ across channels.

- **Creator kit.** If you have a kit, extract it into its own writable folder outside your project. Read `START-HERE.txt` and choose **Try demo** in the launcher for a simulated launch. The Apple silicon kit includes Python. The standard kit requires Python 3.11 or newer with venv and pip.
- **Python CLI.** In an activated virtual environment with Python 3.11 or newer, run `python -I -m pip install compliahead`, then `compliahead --help`. From a project you control, run `compliahead ui --port 8432` and visit <http://localhost:8432/>. The checkout also offers `./compliahead` and the repository-local alias `./nomos`.
- **Editors.** Choose the plugin matching your installed runtime and configure its Python interpreter. Check `compliahead_readiness_status` and verify each hook separately. An on-demand check only covers the inputs you give it.

Start with a dedicated project folder. Studio defaults to Balanced and Local in the creator workflow. Optional background checks, hosted tools and connected services have separate settings. Before connecting an account, read the [privacy notice](https://compliahead.org/privacy) and [terms of use](https://compliahead.org/terms). See [security reporting](https://compliahead.org/security) for sensitive issues.

---

## 1. Socketless Architecture & Core Invariants

The core checks run locally. Studio and remote services use different connection settings.

- **Local hooks.** Lifecycle hooks use standard input, standard output and local files to exchange decisions.
- **WORM SQLite Ledger:** Audit events, integrity checkpoints, policy transitions, and step-up tickets are committed to an append-only Write-Once-Read-Many (WORM) SQLite database (`.nomos42_data/worm_ledger.sqlite3` / `.compliahead_data/`). Concurrency is managed via advisory file locking (`fcntl.flock`), with automatic fallback from `WAL` mode to `TRUNCATE` journal mode when executing within container runtimes.
- **Recovery copies.** The file integrity monitor records file metadata and SHA-256 digests. Recovery from local storage depends on the checkpoint and available file copies.
- **Pure Standard Library Core:** The core micro-kernel requires exclusively the Python 3 standard library and enforces a `<= 380` line-of-code boundary across `engine/` (`Conformity: NOT CLAIMED`).

---

## 2. Founder's Core Values Covenant

These developer conventions describe how the project is maintained. Review available settings for your own workspace.

- **Human review.** Automated checks can prepare evidence and flag changes. Some actions, including grants of write access, require a human review step.
- **Workspace settings.** The maintainer’s private beliefs file is excluded from the distribution. Review the settings you choose during setup.
- **Zero Remarks (`#1 ZERO REMARKS`, §11.1):** Automated output remains strictly factual, concise, and operational. Flattery, cheerleading, unrequested praise, conversational filler, and lifestyle remarks are eliminated.
- **Visual Accessibility Neutrality (`ALL CAPS`, §11.2):** Inputs typed in `ALL CAPS` represent an accessibility preference for eye strain relief. The system enforces `inferred_anger_or_yelling = False` and handles uppercase input with complete neutral parity.
- **Tripartite Epistemic Separation (`F57`):** Discovered exposures are recorded as `SUSPECTED_SECURITY_EXPOSURE`, `CODE_DEFECT`, or `POLICY_GAP`; unverified security exposures are never misclassified as confirmed incidents without primary forensic evidence (`measured_access_log_hash`).
- **Security & Cryptography Discipline:** Operations enforce tamper-evident WORM logging, envelope-encrypted storage, and cryptographic key-shredding boundaries.

---

## 3. Eight Statutory and Standards Ecosystems

CompliAhead provides local rule checks, charter structure verification, and metadata-driven schema scaffolds aligned with eight regulatory and technical ecosystems (legal conformity requires qualified human/counsel review):

1. **ISO/IEC 42001:2023, 42005:2025 & 42006:2025 (AIMS Ecosystem):**
   - **ISO/IEC 42001:** Full Statement of Applicability (`SoA`) coverage across all 38 Annex A controls (`A.2.2` through `A.10.4`) and Clauses 4–10.
   - **ISO/IEC 42005:** Automated AI System Impact Assessment (`AISIA`) across five mandatory pillars (system context, affected stakeholders/rights, 5x5 severity-likelihood matrix, CAS rollback capability, residual risk sign-off).
   - **ISO/IEC 42006:** Independent cross-vendor audit impartiality enforcement (`author_did != auditor_did`).
2. **EU AI Act (Regulation (EU) 2024/1689) & prEN 18286:**
   - Evaluates requirements under Articles 9, 10, 11 (Annex IV), 12, 13, 14, 15, 17, 26, 50(4), 72, 73, and 86.
   - Checks selected elements of CEN-CENELEC `prEN 18286` (Clauses 4–10 and Annex ZA) for Quality Management Systems.
   - Human oversight verification requires a minimum 1,500ms anti-automation dwell time and exact semantic token matching before consequential actions execute.
3. **GDPR (Regulation (EU) 2016/679) & ISO/IEC 27701:2019 (PIMS):**
   - Enforces local-first privacy by design (Art. 25) with zero unconsented telemetry.
   - Includes a local erasure helper using subject-specific Data Encryption Key (`DEK`) shredding (`zeroblob(32)` overwrite + `DELETE` + `TRUNCATE` checkpoint + `VACUUM`).
   - Generates Records of Processing Activities (`RoPA`, Art. 30) and Data Protection Impact Assessments (`DPIA`, Art. 35).
4. **NIST AI RMF 1.0, NIST AI 600-1 & US OMB Directives:**
   - Includes mappings for 72 NIST AI RMF subcategories (`GOVERN 19`, `MAP 18`, `MEASURE 22`, `MANAGE 13`).
   - Evaluates the 12 risk domains of NIST AI 600-1 (Generative AI Profile), including CBRN defense and confabulation boundaries.
   - Enforces OMB `M-24-10`, `M-25-21`, and `M-25-22` provisions regarding data portability, IP retention, and anti-proprietary lock-in.
5. **Singapore IMDA AI Verify & 2026 Agentic AI Framework:**
   - 11 core AI Verify testing pillars.
   - Agentic controls: Action-space bounding (`IMDA-AGENT-C1`), step-up human checkpoints (`IMDA-AGENT-C2`), tamper-evident agent attribution (`IMDA-AGENT-C3`), and multi-agent swarm loop circuit breakers (`IMDA-AGENT-C4`: max depth 3, max token amplification ratio 4.0, zero cyclic handoffs).
6. **11 LF AI & Data Foundation Projects:**
   - Clean schema interoperability with `AIF360`, `ART`, `AIX360`, `UQ360`, `OpenLineage` (Marquez), `Docling`, `Feast`, `Milvus`, `Flyte`, `ONNX Runtime`, and `Compliance-Trestle`.
7. **OWASP Security Surface:**
   - Deterministic scanning for the OWASP Top 10 for Large Language Models (`LLM01`–`LLM10`) and OWASP Top 10 for Agentic Applications (`ASI01`–`ASI10`), including indirect prompt injection, tool hijacking, and persistent memory poisoning.
8. **Digital Content Provenance & Media Authentication:**
   - Compatibility with C2PA 2.1 provenance sidecar manifests and ISCC (`ISO 24138`) content identification algorithms for EU AI Act Article 50(4) synthetic content disclosure.

---

## 4. Progressive Monotonic Governance Profiles

CompliAhead implements a monotonic governance ratchet (`RF-APP-14`):

| Profile | Level | Banner Displayed | Capabilities and Enforcement |
| :--- | :--- | :--- | :--- |
| **`shield`** *(Default)* | 0 | `Conformity: NOT CLAIMED (Shield Security Mode — 100% Security/FIM/OWASP Floor Active)` | Full local WORM FIM, CAS self-healing, OWASP firewall, and secret/PII scanning active. Legal conformity is explicitly not claimed. |
| **`builder`** | 1 | `Conformity: BUILDER_READINESS (SBOM, Lineage & Provenance Active; External Audit Pending)` | Adds automated SPDX 3.0.1 SBOM generation, dataset lineage validation, and C2PA/ISCC provenance tracking. |
| **`enterprise`** | 2 | `Conformity: ENTERPRISE_AIMS_STAGE2_READY (38-Control ISO 42001 SoA & Cross-Vendor Audit Active)` | Enforces the complete 38-control ISO/IEC 42001 SoA, prEN 18286 QMS gates, cross-vendor audit ledger verification, and NIST OSCAL compiler exports. |

---

## 5. Command-Line Interface (`./compliahead` / `./nomos`)

CompliAhead can be invoked directly through `./compliahead` or the legacy alias `./nomos`:

```bash
# Check WORM ledger integrity and automatically restore drifted files from CAS
./compliahead status [--heal]

# Perform a deterministic compliance scan over a target directory or file
./compliahead scan <path>

# Check current publish readiness
./compliahead publish-check

# Preview only. A separate bootstrap command uses its own defaults.
./compliahead questionnaire

# In a fresh Git project, answer once, scan the full project and confirm
# local governance and Git hooks. No background service or automatic staging.
# Review the named signer's details in governance/ before sharing any files.
./compliahead questionnaire --apply
./compliahead publish-check "git push"

# Launch the local review interface on 127.0.0.1
./compliahead ui

# Launch the Remote Streamable-HTTP MCP server on 127.0.0.1:8431
./compliahead mcp-http

# Approve a pending human step-up ticket with dwell-time and semantic token verification
./compliahead approve <ticket_id>

# View or monotonically transition the active governance profile
./compliahead profile <shield|builder|enterprise>

# Inspect or manage temporary scoped write leases
./compliahead lease show

# Export deterministic compliance evidence packages
./compliahead export --format <oscal|spdx|eu-annex4|eu-art73|gdpr-ropa|gdpr-art33>

# Verify arena catalog metadata & run 48 synthetic self-test probes (`arena-live`)
./compliahead arena
./compliahead arena-live

# Run deterministic repeated scenario fuzz loop
./compliahead crucible --simulations 5000

# From a source checkout, build the Python packages, MCP bundles and editor extensions
./compliahead dist

# Build native macOS Ghost HUD .app bundle (Mach-O arm64 + CryptoKit P-256 self-test)
./compliahead macos-app

# From a source checkout, rebuild independently and check the wheel in an isolated project
./compliahead clean-room-verify

# Execute all 7 positive + negative behavioral acceptance oracles
./compliahead oracles

# Verify cross-surface codename alignment or dry-run single-file future rebranding with IPA trademark check
./compliahead brand-sync --check
./compliahead brand-sync --dry-run <CandidateName>

# Exercise or inspect the Tier B Zero-Knowledge Cloud-to-Local E2EE Bridge
./compliahead zk-bridge status
./compliahead zk-bridge pair

# Validate or generate OS protocol manifests for compliahead:// deep-link routing
./compliahead deep-link "compliahead://studio?tab=quorum"
```

### Standard Python Packaging (`pyproject.toml`) & Single-File Brand Token Synchronization
The wheel installs the `compliahead` command through `bootstrap.cli_main:main`. The `nomos` alias stays in the repository. From a trusted source checkout, `./compliahead dist` builds the wheel, source archive, MCP bundles and extension archives under `.nomos42_data/dist/` by default. Use `--output-dir` with a fresh directory for a separate build. Native installers and creator kits have their own build steps. Check branding against `governance/brand_tokens.json` with `./compliahead brand-sync --check`.

---

## 6. Tier B Zero-Knowledge Cloud-to-Local Bridge & Cross-Platform Desktop Shell

### Zero-Knowledge Cloud-to-Local E2EE Bridge (`cloud/zk_crypto.py`, `cloud/zk_local_bridge.py`)
- **Cryptographic Envelope:** Ephemeral P-256 ECDH key agreement (`prime256v1` SPKI OID & sorted-SPKI transcript pinned), RFC 5869 HKDF-SHA256 key derivation, pure-stdlib FIPS 197 AES-256-CTR stream encryption (zero subprocess `argv` key exposure), and Encrypt-then-HMAC-SHA256 authenticated tags (`hmac.compare_digest`).
- **Sovereign Source Boundary:** Raw source code and sensitive local filesystem paths never leave the workstation; `verify_zero_source_code_leakage` enforces summary-hash-only payloads before encryption, and `ZeroKnowledgeBlindRelay` routes monotonic `seq_no` ciphertext envelopes (`MAX_SESSIONS = 256`, `600s` TTL) without holding decryption keys.

### Cross-Platform Tauri v2 Desktop Shell (`apps/desktop_shell/`)
- **Release tools.** Run `./compliahead dist` and `./compliahead clean-room-verify` from a trusted source checkout. These commands require build scripts outside the installed desktop runtime. Creators can use Studio without running either command.
- **Multi-OS Coverage:** Native Rust + Tauri v2 shell (`apps/desktop_shell/tauri.conf.json`, `apps/desktop_shell/src-tauri/`) targeting macOS, Windows, and Linux alongside native SwiftUI/Kotlin hardware companions (`apps/verification/`).
- **Hardened `compliahead://` Deep-Link Router (`apps/desktop_shell/deep_link_router.py`):** Strict host allowlist (`bootstrap`, `studio`, `verify`, `pair`, `trademark`), Trojan-Source bidi/NUL/traversal/symlink rejection, and deterministic `.plist` (macOS), `.desktop` (Linux XDG), and `.reg` (Windows Registry) protocol registration manifests.

---

## 7. Cross-Platform Extensions & Store Discovery Ecosystems

### Visual Studio Code / Cursor / Windsurf (`platforms/vscode_extension/`)
- Real-time diagnostics across all 20 compliance surfaces and WORM FIM status bar drift alerting.
- Sidebar `WebviewViewProvider` (`compliahead.studioView` backed by nonce-bound zero-inline `webview/studio.{html,css,js}`) and `@compliance` Chat Participant (`compliahead.compliance-gate`).
- Packaged deterministically as an Open Packaging Conventions archive (`compliahead-vscode-23.17.0.vsix`).

### Cross-Browser Provenance Shadows (`platforms/browser_extension/`)
- **Google Chrome Web Store MV3:** `platforms/browser_extension/manifest.chrome.json` (`title <= 45` chars, short description `<= 132` chars).
- **Mozilla Firefox Add-ons AMO MV3:** `platforms/browser_extension/manifest.firefox.json` with Gecko ID `extension@compliahead.org` and strict minimum version `140.0`.
- Interactive zero-inline extension popup (`popup.{html,css,js}`) and deterministic `16/48/128` PNG shield icons generated via `platforms/browser_extension/build_manifests.py`.

### Raycast Store Extension (`platforms/raycast_extension/`)
- AI Tools: `src/tools/check-compliance-gaps.js` and `src/tools/vet-brand-name.js`.
- Commands: `src/check-compliance.js` (live scan view) and `src/open-compliance-studio.js`, packaged deterministically as `compliahead-raycast-23.17.0.zip`.

### Native macOS Ghost HUD & Hardware Companions (`apps/verification/`)
- Native macOS `.app` bundle compiler (`scripts/build_macos_app_bundle.py`) compiling `apps/verification/macos_desktop/NomosVerifierApp.swift` into `.nomos42_data/dist/CompliAheadVerifier.app` (`arm64` Mach-O + `CryptoKit` P-256 self-test) alongside iOS, watchOS, and WearOS StrongBox companions.

### Remote Streamable-HTTP MCP Apps Server (`platforms/agent_ecosystems/remote_mcp_apps_server.py`)
- Protocol support: MCP `2025-03-26` Streamable-HTTP (`POST /mcp`, `GET /mcp`), zero-inline Telegram Mini App (`telegram_mini_app.{html,css,js}`), OpenAI Apps SDK (`chatgpt.com/apps`), and Anthropic Claude MCP Apps (`claude.ai/directory`).
- RFC 8414 OAuth 2.0 Discovery (`/.well-known/oauth-authorization-server`, `/.well-known/oauth-protected-resource`), RFC 7591 Dynamic Client Registration (DCR), and RFC 7636 PKCE (`S256`).
- Interactive Skybridge UI Resource: `ui://compliahead/compliance-studio`.
- 5 Intent-SEO Tools: `check_compliance_gaps`, `run_compliance_check`, `start_compliance_questionnaire`, `vet_brand_trademark_ipa`, and `verify_publish_readiness`.

### Official MCP Registry, Smithery, Gemini CLI & Claude Marketplace
- Official MCP Registry manifest: `platforms/mcp_registry/server.json` (`org.compliahead/compliahead`) & Smithery manifest: `platforms/mcp_registry/smithery.yaml`.
- Google Gemini CLI Extension manifest: `gemini-extension.json`.
- **Claude Code.** From the repository root, use `claude --plugin-dir .` to test a local checkout. For a marketplace install, first check the version in `.claude-plugin/marketplace.json` and `.claude-plugin/plugin.json`. Use `/plugin marketplace add jeffmichaeljohnson-tech/compliahead` followed by `/plugin install compliahead@compliahead-marketplace` when that version matches the release you want. The server needs Python 3.11 or newer available as `python3`.
- OpenAI Custom GPT Manifest (`platforms/agent_ecosystems/chatgpt_app_manifest.json`), Anthropic Claude Connector Manifest (`platforms/agent_ecosystems/claude_connector_manifest.json`), and Cross-OS CI + Behavioral Oracles (`.github/workflows/compliahead-ci.yml`, `standards/acceptance_oracles/oracle_runner.py`).

<!-- mcp-name: org.compliahead/compliahead -->
