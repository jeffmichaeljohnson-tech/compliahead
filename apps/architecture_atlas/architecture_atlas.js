(function () {
  "use strict";

  // status: "repo" = VERIFIED IN REPO (paths on disk) · "external" = CATEGORY B EXTERNAL ceremony.
  // paths: repo-relative files or directories; external nodes list only their in-repo harness.
  const PY = "/opt/homebrew/bin/python3 -I -m unittest ";
  // Under Python 3.15 -I (PYTHONSAFEPATH=1) `-m unittest tests/x.py` cannot import `tests`; discover with -p works.
  const T = function (pattern) { return PY + "discover -s tests -p '" + pattern + "'"; };
  const W2 = T("test_v1_wave2_*.py");
  const NODE_META = {
    "s1-past": { status: "repo", title: "PAST • Foundation Phases 1–26.5 (REQ-01..REQ-50)", paths: ["governance/REQUIREMENTS_LOCK.json", "engine/integrity_ledger.py"], verify: T("test_phase35_readiness_oracle.py"), desc: "VERIFIED_PRIMARY_FACT: Kernel genesis through the Item 1 ballot (1A/2A/3A/4A) and WORM seq_no = 44, covering locked requirements REQ-01..REQ-50." },
    "s1-kernel": { status: "repo", title: "PersistentWormLedgerFIM Sovereign Micro-Kernel", paths: ["engine/integrity_ledger.py", "engine/ledger_verify.py"], verify: T("test_nomos42_suite.py"), desc: "VERIFIED_PRIMARY_FACT: Tamper-evident RFC 6962 WORM SQLite ledger with external P-256 authority sealing, <1ms CAS quarantine rollback, and key-shredding." },
    "s1-shields": { status: "repo", title: "16 Guard Shields + Agent Config/Trojan Scanner", paths: ["shields/", "engine/agent_config_scanner.py", "arena/"], verify: T("test_phase6_shields_and_omnishadow.py"), desc: "VERIFIED_PRIMARY_FACT: 16 deterministic guard planes + Unicode Trojan/MCP config scanner validated across 153 Arena contenders (F1=1.000)." },
    "s1-oslayer": { status: "repo", title: "Item 1 Ballot Locked (REQ-48): 1A · 2A · 3A · 4A + Glacier", paths: ["apps/command_center/static/os_layer.js", "apps/desktop_shell/src-tauri/"], verify: T("test_phase24_item1_ballot_wiring.py"), desc: "VERIFIED_PRIMARY_FACT: Adaptive first-run root, ActivationPolicy::Accessory menu-bar shell, 15-second 3-step setup with Covenant at the gate, Cmd+K focused step-up, and PUBLISH_RELEASE &diff_sha256= server-pinned challenge binding." },
    "s1-present": { status: "repo", title: "PRESENT • 100% In-Repo v1 Complete (seq_no 45–46, 55/55)", paths: ["governance/REQUIREMENTS_LOCK.json", "standards/acceptance_oracles/v1_oracles.py", "apps/architecture_atlas/index.html", "apps/architecture_atlas/atlas_hub.css", "readiness/clean_room_smoke.py", "standards/acceptance_oracles/v1_wave6_oracles.py", "readiness/clean_room_v1_probes.py"], verify: PY + "discover -s tests -v", desc: "VERIFIED_PRIMARY_FACT (merged seq_no = 46 tree): 84 Wave-1 + 83 Wave-2 & Red-Team deliverables across 437 regular workspace files, 546+ passing isolated Python unit tests + 21/21 offline Rust cargo test & clippy -D warnings, 55/55 locked requirements, 12/12 zero-residue behavioral oracles, 21/21 brand-synced manifests, 13 deterministic .nomos42_data/dist/ archives + CompliAheadVerifier.app, and 5/5 bidirectional cross-vendor audit logs. Conformity: NOT CLAIMED. WAVE 3 GA (in this tree, checked by tests/test_v1_wave3_lane*.py and ORACLE_12): CompliAhead public MCP/Registry/PyPI brand de-aliasing, ceremony server-pinned diff_sha256 verification, PassKit/C2PA X.509 id-kp-documentSigning PKI readiness, win32 TTY/pipe portability + apply_win32_protected_locks.py, ./compliahead updater-manifest --build P-256 signing, SLSA provenance isolation, Homebrew Cask & Winget v1.6.0 manifests, Apple PrivacyInfo.xcprivacy + RGB-1024 icons (ITMS-91053/ITMS-90717), Wear OS network_security_config.xml (aapt2), VS Code .vsix OPC <Asset> metadata, MV3 icon32.png and Raycast ray lint readiness. NEXT-WAVE (in this tree, checked by tests/test_v1_nw_lane5_atlas_hub_cleanroom_and_oracles.py): the dedicated Optical Glass Hub apps/architecture_atlas/index.html + atlas_hub.css replaces the former byte-identical Atlas copy (ORACLE_12 also refuses an Atlas copy or an inline-styled Hub), and the clean-room wheel smoke drives the unpacked compliahead_mcp stdio server (initialize + tools/list + tools/call) and the compliahead console script. NEXT-WAVE (VERIFIED_PRIMARY_FACT, staged in this tree, checked by tests/test_v1_nw_lane1..4_*.py): portable plugin MCP bridges (platforms/*_plugin/scripts/run_mcp_bridge.py for Grok, Cursor, Windsurf and Codex), the 12-surface extended native/installer brand drift detector and browser Stage-2 full (qx, qy) auditor coordinate pinning. PENDING HUMAN CREDENTIALS: the Owner physical-TTY cutover seq_no = 46 -> 47 is not yet verified in this tree. WAVE-5 PRE-SEAL CONVERGENCE (lane 5 in this tree, checked by tests/test_v1_w5_lane5_convergence_atlas_and_e2e.py): a clean-room wheel MCP tools/call and ORACLE_12 checks of the stage promoter and readiness doctor once they are on disk. UNVERIFIED_HYPOTHESIS here until the stage merge runs tests/test_v1_w5_lane1..4_*.py: the transactional content-diff stage promoter scripts/promote_stage_to_canonical.py, the Tier 1/2/3 scripts/category_b_readiness_doctor.py, 9-tool V1 MCP/OpenAPI parity and CI/MV3 hardening. WAVE-6 CONVERGENCE (lane 5 in this tree, checked by tests/test_v1_w6_lane5_cleanroom_oracles_and_atlas.py): standards/acceptance_oracles/v1_wave6_oracles.py ORACLE_12 checks of the staged root manifests, export-binder + verify-binder and the signing-plan dry run once each is on disk, and readiness/clean_room_v1_probes.py 0o755 wheel bridge modes with setuid/setgid/sticky bits stripped. UNVERIFIED_HYPOTHESIS here until the stage merge runs tests/test_v1_w6_lane1..4_*.py: the 3-seal Owner cutover checklist seq_no = 45 -> 46 -> 47 -> 48, the compliahead export-binder RFC 3161 ZIP CLI, MCP/REST .zip binder parity, the Autopilot OS-registration safety guard and scripts/execute_signing_plan.py; each Owner seal stays PENDING HUMAN CREDENTIALS." },
    "s1-wave1": { status: "repo", title: "Wave 1 (seq_no = 45): 84 Deliverables Across 4 Lanes", paths: ["apps/autopilot/service_manifests.py", "apps/desktop_shell/updater_verifier.py", "apps/verification/qr_iso18004.py", "cloud/zk_companion_relay.py", "platforms/grok_plugin/", "platforms/cursor_plugin/", ".github/workflows/compliahead-release.yml", "cloud/supabase/migrations/001_zk_braid_shadow_rls.sql", "apps/command_center/static/offline_auditor_verifier.js"], verify: T("test_v1_lane[1-4]_*.py"), desc: "VERIFIED_PRIMARY_FACT: Clean-venv OS daemons, signed updater, zero-LAN ISO 18004 V7-V9 BCH(0x1F25) CA1. receipts + E2EE zk_companion_relay, Grok + Cursor plugins, tag-gated release workflow, WORM/RLS SQL + Deno Edge RPC, and the offline auditor verifier." },
    "s1-wave2": { status: "repo", title: "Wave 2 + Red-Team Hardening (seq_no = 46): 83 Deliverables Across 5 Lanes", paths: ["cloud/https_transport_guard.py", "bootstrap/fs_file_lock.py", "bootstrap/cli_v1_commands.py", "apps/desktop_shell/src-tauri/src/workspace_paths.rs", "scripts/stage_tauri_runtime.py", "platforms/windsurf_plugin/", "cloud/supabase/config.toml", "standards/acceptance_oracles/v1_oracles.py"], verify: W2, desc: "VERIFIED_PRIMARY_FACT: https_transport_guard SSRF/DNS-rebinding shield, cross-OS fs_file_lock (POSIX fcntl + win32 msvcrt) + staged protected-path Win32 lock transforms, /Applications + writable workspace split, --stage-dir runtime stager, PUBLISH_RELEASE &diff_sha256= pin, NOMOS_MCP_BEARER_TOKEN >=32-char floor, --pin-endpoint RFC 3161 TSA verification, Windsurf plugin, Supabase config.toml, and 12/12 zero-residue oracles." },
    "s1-surfaces": { status: "repo", title: "21 Ecosystem Surfaces (incl. Grok, Cursor & Windsurf)", paths: ["platforms/", "mcp/", "extensions/", "bootstrap/brand_sync.py"], verify: T("test_phase12_extensions_native_brand_and_oracles.py"), desc: "VERIFIED_PRIMARY_FACT: 21 local and adapter surfaces with 21/21 manifests aligned to governance/brand_tokens.json and 13 deterministic .nomos42_data/dist/ release archives + CompliAheadVerifier.app. WAVE 3 GA (in this tree, checked by tests/test_v1_wave3_lane*.py and ORACLE_12): public brand de-aliasing to mcp/compliahead_mcp_server.py, compliahead_* MCP tools and a compliahead-only PyPI console script. NEXT-WAVE (VERIFIED_PRIMARY_FACT, staged in this tree, checked by tests/test_v1_nw_lane1..4_*.py): portable plugin MCP bridges (platforms/*_plugin/scripts/run_mcp_bridge.py for Grok, Cursor, Windsurf and Codex) and the 12-surface extended native/installer brand drift detector." },
    "s1-future": { status: "external", title: "FUTURE • 7-Stage Category B GA Playbook & v1.1+ Horizon", paths: ["scripts/category_b_desktop_notarize.py", "scripts/category_b_domain_and_store_preflight.py"], verify: W2, desc: "CATEGORY B EXTERNAL: 7-stage dependency-ordered external GA rollout (Stage 1 Domain/DNS/AASA/DAL -> Stage 2 Supabase ZK Braid + PyPI OIDC -> Stage 3 Desktop Signing/Notarization -> Stage 4 Mobile/Wrist Enclave & Stores -> Stage 5 MCP Registry + .mcpb -> Stage 6 Browser/IDE Stores -> Stage 7 Wallet/C2PA PKI & ISO/IEC 42006 Stage-2 CAB Audit). Conformity: NOT CLAIMED. WAVE 3 IN-REPO PREFLIGHT (in this tree): store-asset, updater/package-manifest and PKI readiness work is in repo, checked by tests/test_v1_wave3_lane*.py; every external stage above still runs outside the repo." },
    "s1-ext-desktop": { status: "external", title: "Stage 3: Apple Developer ID notarytool Staple & Windows EV/OV Authenticode", paths: ["scripts/category_b_desktop_notarize.py"], verify: W2, desc: "CATEGORY B EXTERNAL: Stage 3 of the GA Playbook — stage_tauri_runtime.py --stage-dir, inside-out Apple Developer ID signing + notarytool stapling, Windows EV/OV Authenticode, and post-staple ES256 latest.json. WAVE 3 IN-REPO PREFLIGHT (in this tree): ./compliahead updater-manifest --build P-256 authority signing, draft GitHub Release SLSA provenance isolation, and Homebrew Cask & Winget v1.6.0 manifests; signing and notarization stay external." },
    "s1-ext-devices": { status: "external", title: "Stage 4: Physical iPhone / Apple Watch / Wear OS Enclave Runs & TestFlight / Play", paths: ["apps/verification/ios_companion/", "apps/verification/watchos/", "apps/verification/wearos/"], verify: T("test_v1_lane2_mobile_and_transport.py"), desc: "CATEGORY B EXTERNAL: Stage 4 of the GA Playbook — live biometric dwell tests on physical iOS, watchOS, and Wear OS (org.compliahead.watch + org.compliahead.mobile) hardware and TestFlight / Play Console tracks. WAVE 3 IN-REPO PREFLIGHT (in this tree): Apple PrivacyInfo.xcprivacy + RGB-1024 App Store icons (ITMS-91053/ITMS-90717) and Wear OS network_security_config.xml (aapt2); hardware runs stay external." },
    "s1-ext-stores": { status: "external", title: "Stages 1, 2, 5 & 6: Domain AASA/DAL, PyPI OIDC, MCP Registry & Store Reviews", paths: ["scripts/category_b_domain_and_store_preflight.py", "platforms/mcp_registry/"], verify: W2, desc: "CATEGORY B EXTERNAL: Stage 1 /.well-known/{apple-app-site-association,assetlinks.json} DNS/TLS, Stage 2 PyPI OIDC Pending Publisher, Stage 5 DNS-authenticated MCP Registry + compliahead-v23.0.0.mcpb, and Stage 6 VS Code / OpenVSX / Raycast / CWS / AMO reviews. WAVE 3 IN-REPO PREFLIGHT (in this tree): mcp/compliahead_mcp_server.py + compliahead-only PyPI console script, VS Code .vsix OPC Marketplace <Asset> metadata, MV3 icon32.png, and Raycast Store ray lint readiness; reviews stay external." },
    "s1-ext-pki": { status: "external", title: "Stages 2 & 7: Supabase ZK Braid Cloud Push, Wallet PKI & C2PA Trust List X.509", paths: ["apps/verification/qr_and_wallet_pass.py"], verify: T("test_phase17_slice_a_and_mcp_adversarial.py"), desc: "CATEGORY B EXTERNAL: Stage 2 live supabase db push + body-HMAC Edge Function secret provisioning, plus Stage 7 Apple / Google Wallet PKI and C2PA Trust List X.509 issuer certificates. WAVE 3 IN-REPO PREFLIGHT (in this tree): PassKit/C2PA X.509 id-kp-documentSigning PKI readiness checks; issuer certificates stay external." },
    "s1-ext-cab": { status: "external", title: "Stage 7: Accredited ISO/IEC 42006 Stage-2 CAB Assessment", paths: ["apps/command_center/static/CompliAhead_Stage2_Offline_Auditor_Verifier.html"], verify: T("test_v1_lane4_auditor_tsa_and_oracles.py"), desc: "CATEGORY B EXTERNAL: Stage 7 terminal human lead-auditor assessment by an accredited ISO/IEC 42006 certification body inspecting the offline verifier and signed Binder ZIP. Conformity: NOT CLAIMED." },

    "s2-merkle-root": { status: "repo", title: "RFC 6962 Epoch Merkle Root & External P-256 Seal", paths: ["engine/integrity_ledger.py"], verify: T("test_nomos42_suite.py"), desc: "VERIFIED_PRIMARY_FACT: Append-only SQLite WORM ledger (runtime file .nomos42_data/worm_ledger.sqlite3) serialized via POSIX fcntl.flock (with cross-OS win32 msvcrt lock transforms staged in patches/staged/integrity_ledger_v23_win32_lock.py & policy_gate_v23_win32_lock.py) and signed by the external P-256 authority key." },
    "s2-merkle-branch": { status: "repo", title: "Domain-Separated 0x01 Interior Merkle Nodes", paths: ["engine/integrity_ledger.py"], verify: T("test_nomos42_suite.py"), desc: "VERIFIED_PRIMARY_FACT: Interior SHA-256 tree branches proving causal ordering across every hook and checkpoint." },
    "s2-hook-leaves": { status: "repo", title: "4 Socketless Hooks + Unicode Trojan Pre-Tool Gate", paths: ["scripts/hooks/", "engine/agent_config_scanner.py"], verify: T("test_phase26_redteam_hooks_and_refactor.py"), desc: "VERIFIED_PRIMARY_FACT: Zero-socket POSIX hooks inspecting shell commands, **/SKILL.md, **/hooks.json, .gemini/, and bidi/zero-width trojans." },
    "s2-cas-vault": { status: "repo", title: "ScopedWriteLeaseFIM & <1ms CAS Quarantine Vault", paths: ["engine/integrity_ledger.py"], verify: T("test_nomos42_suite.py"), desc: "VERIFIED_PRIMARY_FACT: Blocks unleased mutations across 437 regular workspace files, restores the SHA-256 baseline from .nomos42_data/cas_quarantine/ in <1ms, and enforces GDPR Art.17 DEK key-shredding." },
    "s2-tier1": { status: "repo", title: "Tier 1 (3A): 15-Second 3-Step V5 Glacier Setup", paths: ["apps/command_center/autopilot_detail_routes.py"], verify: T("test_phase24_item1_ballot_wiring.py"), desc: "VERIFIED_PRIMARY_FACT: Cross-OS lock-serialized (POSIX fcntl + win32 msvcrt via fs_file_lock.py) progressive onboarding draft preserving scene, sections, and custom beliefs." },
    "s2-tier2": { status: "repo", title: "Tier 2 (3A): Cryptographic HMAC Covenant at Release", paths: ["bootstrap/covenant_core_values.py"], verify: T("test_phase26_audit_remediations.py"), desc: "VERIFIED_PRIMARY_FACT: verify_human_ai_covenant checks HUMAN_AI_COMPLIANCE_COVENANT.json and binds the accountable human via hmac.compare_digest." },
    "s2-binder": { status: "repo", title: "Auditor-Ready Evidence Binder ZIP", paths: ["apps/autopilot/binder_organizer.py", "engine/exporters.py"], verify: T("test_v1_lane4_auditor_tsa_and_oracles.py"), desc: "VERIFIED_PRIMARY_FACT: Exports SHA-256 sealed ISO 42001 SoA, EU Annex IV, GDPR Art.30 RoPA, SPDX 3.0.1, and OSCAL 1.1.2 bundles." },

    "s3-vectors": { status: "repo", title: "Multi-Vector Outbound Release Interceptor", paths: ["bootstrap/publish_command_detector.py"], verify: T("test_phase4_bootstrap_and_publish.py"), desc: "VERIFIED_PRIMARY_FACT: Intercepts git push, gh release, vercel --prod, npm publish, twine, docker push, and supabase deploy." },
    "s3-gate1": { status: "repo", title: "Airlock Door 01: Local POSIX & Tauri Guard", paths: ["apps/desktop_shell/src-tauri/src/shell_process.rs"], verify: T("test_phase26_tauri_native_smoke.py"), desc: "VERIFIED_PRIMARY_FACT: Regular-file non-symlink checks, Unix ancestor ownership, graceful SIGTERM terminate_worker shutdown, and 21/21 offline Rust cargo test & clippy -D warnings." },
    "s3-gate2": { status: "repo", title: "Airlock Door 02: 7-Gate + Pinned Authorize-Release Verifier", paths: ["apps/command_center/ceremony_state.py"], verify: T("test_phase23_os_layer_live_ceremony.py"), desc: "VERIFIED_PRIMARY_FACT: Consumes the server-pinned PUBLISH_RELEASE &diff_sha256= challenge (os_layer.js workspace_digest / merkle_root binding) once, verifies passkey or non-cameraless companion quorum, Covenant HMAC, and WORM cleanliness. WAVE 3 GA (in this tree, checked by tests/test_v1_wave3_lane*.py and ORACLE_12): ceremony server-pinned diff_sha256 verification." },
    "s3-breaker": { status: "repo", title: "Fail-Closed Release circuit_breaker", paths: ["bootstrap/publish_gate.py"], verify: T("test_phase4_bootstrap_and_publish.py"), desc: "VERIFIED_PRIMARY_FACT: Trips a fail-closed hold on unsigned C2PA media, forbidden copyleft licenses, unverified Covenant, or WORM drift." },
    "s3-gate3": { status: "repo", title: "Airlock Door 03: 5/5 Cross-Vendor Audit Logs & CI", paths: ["governance/audit_logs/claude_phase24_cross_vendor_audit.json", ".github/workflows/compliahead-ci.yml"], verify: PY + "discover -s tests -v", desc: "VERIFIED_PRIMARY_FACT: 5/5 bidirectional cross-vendor audit logs plus the 546+ Python & 21/21 Rust CI matrix before any external release egress." },
    "s3-arena": { status: "repo", title: "153-Contender Governance Arena (F1=1.000)", paths: ["arena/"], verify: T("test_phase8_cloud_and_arena.py"), desc: "VERIFIED_PRIMARY_FACT: Deterministic adversarial benchmark at 1.000 precision/recall across prompt, supply-chain, and config attacks." },
    "s3-sh1": { status: "repo", title: "Shield 01: OWASP LLM & Agentic ASI", paths: ["engine/domains/agentic_owasp_firewall_engine.py"], verify: T("test_phase6_shields_and_omnishadow.py"), desc: "VERIFIED_PRIMARY_FACT: Blocks prompt injection, tool hijacking, and agentic memory poisoning." },
    "s3-sh2": { status: "repo", title: "Shield 02: On-Device SLM Firewall", paths: ["shields/on_device_slm_firewall.py"], verify: T("test_phase6_shields_and_omnishadow.py"), desc: "VERIFIED_PRIMARY_FACT: Local semantic classifier with zero external cloud egress." },
    "s3-sh3": { status: "repo", title: "Shield 03: C2PA 2.1 Provenance Gate", paths: ["shields/media_fingerprints.py"], verify: T("test_phase6_shields_and_omnishadow.py"), desc: "VERIFIED_PRIMARY_FACT: Verifies synthetic media provenance manifests for EU AI Act Art.50." },
    "s3-sh4": { status: "repo", title: "Shield 04: ISCC ISO 24138 Digest", paths: ["shields/media_fingerprints.py"], verify: T("test_phase6_shields_and_omnishadow.py"), desc: "VERIFIED_PRIMARY_FACT: Content-derived perceptual fingerprinting across media assets." },
    "s3-sh5": { status: "repo", title: "Shield 05: Brand Clearance Studio", paths: ["shields/brand_clearance.py"], verify: T("test_phase6_shields_and_omnishadow.py"), desc: "VERIFIED_PRIMARY_FACT: Screens candidate product marks prior to public release." },
    "s3-sh6": { status: "repo", title: "Shield 06: IPA Phonetic Trademark", paths: ["shields/ip_trademark_engine.py"], verify: T("test_phase6_shields_and_omnishadow.py"), desc: "VERIFIED_PRIMARY_FACT: Offline IPA phonetic and Levenshtein collision detector." },
    "s3-sh7": { status: "repo", title: "Shield 07: Legal Policy Sync Gate", paths: ["shields/legal_policy_sync_gate.py"], verify: T("test_phase6_shields_and_omnishadow.py"), desc: "VERIFIED_PRIMARY_FACT: Verifies /privacy and /terms disclosures match detected AI SDKs." },
    "s3-sh8": { status: "repo", title: "Shield 08: WCAG Accessibility Fixer", paths: ["shields/wcag_autofixer.py"], verify: T("test_phase6_shields_and_omnishadow.py"), desc: "VERIFIED_PRIMARY_FACT: Audits and synthesizes accessible HTML contrast and ARIA patches." },
    "s3-sh9": { status: "repo", title: "Shield 09: Agent Config & Trojan Scanner", paths: ["engine/agent_config_scanner.py"], verify: T("test_phase26_redteam_hooks_and_refactor.py"), desc: "VERIFIED_PRIMARY_FACT: Scans MCP/hook configs and SKILL.md files for shell injection and Unicode trojans." },
    "s3-sh10": { status: "repo", title: "Shield 10: Bounded Shadow Daemon", paths: ["shields/shadow_daemon.py"], verify: T("test_phase6_shields_and_omnishadow.py"), desc: "VERIFIED_PRIMARY_FACT: Socketless background workspace sweep coordinator." },
    "s3-sh11": { status: "repo", title: "Shield 11: PII & Secret Redaction", paths: ["shields/redaction_primitives.py"], verify: T("test_phase6_shields_and_omnishadow.py"), desc: "VERIFIED_PRIMARY_FACT: Scrubs credentials and personal identifiers before ledger persistence." },
    "s3-sh12": { status: "repo", title: "Shield 12: Creator Authorship Plane", paths: ["shields/creator_and_authorship.py"], verify: T("test_phase6_shields_and_omnishadow.py"), desc: "VERIFIED_PRIMARY_FACT: Tracks human authorship attribution and licensed provenance." },
    "s3-sh13": { status: "repo", title: "Shield 13: Solopreneur Shield Pack", paths: ["shields/solopreneur_smb_shield.py"], verify: T("test_phase6_shields_and_omnishadow.py"), desc: "VERIFIED_PRIMARY_FACT: Right-sized statutory floor for solo founders and indie builders." },
    "s3-sh14": { status: "repo", title: "Shield 14: SMB Regional Statute Packs", paths: ["shields/smb_regional_packs.py"], verify: T("test_phase6_shields_and_omnishadow.py"), desc: "VERIFIED_PRIMARY_FACT: Covers CO SB 24-205, IL HB 3773, NYC LL144, and CA AB 3030." },
    "s3-sh15": { status: "repo", title: "Shield 15: CI Pipeline Guard", paths: ["shields/pipeline_shields.py"], verify: T("test_phase6_shields_and_omnishadow.py"), desc: "VERIFIED_PRIMARY_FACT: Hardens GitHub Actions, container pins, and release scripts." },
    "s3-sh16": { status: "repo", title: "Shield 16: Causal Timeline Plane", paths: ["shields/timeline_and_shadow_planes.py"], verify: T("test_phase6_shields_and_omnishadow.py"), desc: "VERIFIED_PRIMARY_FACT: Forensic checkpoint timeline for deterministic replay." },

    "s4-f1": { status: "repo", title: "Primary Path (4A): Touch ID WebAuthn ES256 UV=1", paths: ["apps/verification/webauthn_crypto.py"], verify: T("test_phase5_multimodal_verification.py"), desc: "VERIFIED_PRIMARY_FACT: Hardware P-256 user-verified assertion verified server-side against the enrolled guardian SPKI." },
    "s4-f2": { status: "repo", title: "Paired Watch/Phone Confirm Code (Anti-Pocket-Tap)", paths: ["apps/verification/companion_receipt_verifier.py"], verify: T("test_phase5_multimodal_verification.py"), desc: "VERIFIED_PRIMARY_FACT: 3-candidate code matching + >=1500ms dwell signed into a COMPLIAHEAD-COMPANION-V1 receipt." },
    "s4-f3": { status: "repo", title: "Multimodal Optical & Kinematic Quorum", paths: ["apps/verification/liveness_signals.py"], verify: T("test_phase5_multimodal_verification.py"), desc: "VERIFIED_PRIMARY_FACT: 3-frame screen-chroma reflection + physical gesture/IMU liveness signals." },
    "s4-f4": { status: "repo", title: "Cameraless Report-Only Non-Promotion Guard", paths: ["apps/verification/cameraless_quorum.py"], verify: T("test_phase5_multimodal_verification.py"), desc: "VERIFIED_PRIMARY_FACT: Accessibility fallback recorded as REPORT_ONLY_CAMERALESS and never promoted to hardware proof." },
    "s4-combiner": { status: "repo", title: "Single-Use Pinned Release Authorization Receipt", paths: ["apps/command_center/ceremony_state.py"], verify: T("test_phase23_os_layer_live_ceremony.py"), desc: "VERIFIED_PRIMARY_FACT: Binds PUBLISH_RELEASE &diff_sha256= to workspace_digest / merkle_root and issues FIM-HMAC server_receipt_hmac_sha256 once per challenge; rehearsal labeled LOCAL_REHEARSAL." },
    "s4-zkbridge": { status: "repo", title: "Envelope-Encrypted ZK Pairing Bridge + https_transport_guard", paths: ["cloud/zk_local_bridge.py", "cloud/zk_crypto.py", "cloud/https_transport_guard.py"], verify: W2, desc: "VERIFIED_PRIMARY_FACT: P-256 ECDH + AES-256-CTR + HMAC-SHA256; https_transport_guard is the SSRF / DNS-rebinding shield on opt-in https:// egress." },
    "s4-dag-e0": { status: "repo", title: "Braid-Merkle Genesis Epoch E0", paths: ["cloud/sovereign_control_plane.py"], verify: T("test_phase8_cloud_and_arena.py"), desc: "VERIFIED_PRIMARY_FACT: Common causal root anchoring workstation and companion branches." },
    "s4-dag-a": { status: "repo", title: "Workstation primary_replica Branch", paths: ["cloud/zk_local_bridge.py"], verify: T("test_phase8_cloud_and_arena.py"), desc: "VERIFIED_PRIMARY_FACT: Offline-capable workstation branch committing local WORM Merkle epochs." },
    "s4-dag-b": { status: "repo", title: "Paired Companion Receipt Branch", paths: ["apps/verification/qr_and_wallet_pass.py", "cloud/zk_companion_relay.py"], verify: T("test_v1_lane2_mobile_and_transport.py"), desc: "VERIFIED_PRIMARY_FACT: Mobile/wrist receipt branch merging signed quorum outcomes over optical QR or the E2EE companion relay." },
    "s4-dag-merge": { status: "repo", title: "5,000:1 Deterministic CRDT Diamond Merge", paths: ["cloud/sovereign_control_plane.py"], verify: T("test_phase8_cloud_and_arena.py"), desc: "VERIFIED_PRIMARY_FACT: Compresses 5,000 WORM leaves into 1 rollup row (99.98% storage savings)." },
    "s4-budget": { status: "repo", title: "$0.00/mo BudgetQuotaGuard circuit_breaker", paths: ["cloud/sovereign_control_plane.py"], verify: T("test_phase8_cloud_and_arena.py"), desc: "VERIFIED_PRIMARY_FACT: Trips at 80% free-tier quota into LOCAL_ONLY_SOVEREIGN_MODE with zero credit card." },

    "s5-hub": { status: "repo", title: "CompliAhead v23.0 Brand-Synced Core Hub (21/21)", paths: ["bootstrap/brand_sync.py", "scripts/build_release_distributions.py", "governance/brand_tokens.json"], verify: T("test_phase12_extensions_native_brand_and_oracles.py"), desc: "VERIFIED_PRIMARY_FACT: 21/21 manifests aligned to brand tokens; 13 deterministic .nomos42_data/dist/ release archives (wheel, sdist, .mcpb, MV3, VSIX, Raycast, plugin bundles) + CompliAheadVerifier.app." },
    "s5-u1": { status: "repo", title: "01 • ./compliahead & ./nomos CLI (v1 commands)", paths: ["bootstrap/cli_main.py", "bootstrap/cli_v1_commands.py"], verify: W2, desc: "VERIFIED_PRIMARY_FACT: CLI entry point plus the v1 command set; ships in the PyPI wheel/sdist." },
    "s5-u2": { status: "repo", title: "02 • 4 Socketless POSIX Hooks", paths: ["scripts/hooks/"], verify: T("test_phase26_redteam_hooks_and_refactor.py"), desc: "VERIFIED_PRIMARY_FACT: WORM-protected hooks (IMMUTABLE_PROTECTED_PREFIXES)." },
    "s5-u3": { status: "repo", title: "03 • Local Stdio MCP Server", paths: ["mcp/nomos_mcp_server.py", "mcp/compliahead_mcp_server.py", "readiness/clean_room_smoke.py"], verify: T("test_phase10_mcp_and_shields_adversarial.py"), desc: "VERIFIED_PRIMARY_FACT: Zero-socket stdio MCP server. The clean-room smoke (readiness/clean_room_smoke.py) runs it from the unpacked wheel as compliahead_mcp.compliahead_mcp_server and requires exactly the compliahead_* tools declared in source." },
    "s5-u4": { status: "repo", title: "04 • Streamable-HTTP MCP (:8431)", paths: ["platforms/agent_ecosystems/remote_mcp_apps_server.py"], verify: T("test_phase17_slice_a_and_mcp_adversarial.py"), desc: "VERIFIED_PRIMARY_FACT: Loopback OAuth PKCE server with NOMOS_MCP_BEARER_TOKEN (>=32-char floor), unauthenticated /.well-known/{apple-app-site-association,assetlinks.json}, and dual COMPLIAHEAD_ANDROID_CERT_SHA256 (org.compliahead.watch + org.compliahead.mobile); public TLS hosting is Category B Stage 1." },
    "s5-u5": { status: "repo", title: "05 • Claude Plugin & .mcpb", paths: ["platforms/claude_marketplace/", "scripts/build_mcpb_bundle.py"], verify: T("test_phase11_packaging_zk_desktop_and_studio.py"), desc: "VERIFIED_PRIMARY_FACT: Deterministic compliahead-v23.0.0.mcpb bundle; directory submission is Category B Stage 5." },
    "s5-u6": { status: "repo", title: "06 • Antigravity Governance Skill", paths: [".agents/plugins/nomos42/"], verify: T("test_phase7_platforms_and_extensions.py"), desc: "VERIFIED_PRIMARY_FACT: Native AGY skill active in workspace (protected prefix)." },
    "s5-u7": { status: "repo", title: "07 • OpenAI ChatGPT / Codex Plugin", paths: ["platforms/codex_plugin/"], verify: T("test_phase15_openai_plugins_and_autopilot_hardening.py"), desc: "VERIFIED_PRIMARY_FACT: Hooks, MCP bridge, and manifest; OpenAI app review is Category B." },
    "s5-u8": { status: "repo", title: "08 • Gemini CLI Extension", paths: ["gemini-extension.json"], verify: T("test_phase7_platforms_and_extensions.py"), desc: "VERIFIED_PRIMARY_FACT: Brand-synced extension manifest." },
    "s5-u9": { status: "repo", title: "09 • VS Code VSIX", paths: ["platforms/vscode_extension/"], verify: T("test_phase7_platforms_and_extensions.py"), desc: "VERIFIED_PRIMARY_FACT: Webview + @compliance + openOsLayer; Marketplace/OpenVSX publish is Category B Stage 6." },
    "s5-u10": { status: "repo", title: "10 • Chrome MV3 Extension", paths: ["platforms/browser_extension/manifest.chrome.json"], verify: T("test_phase7_platforms_and_extensions.py"), desc: "VERIFIED_PRIMARY_FACT: Zero-inline MV3 zip; Chrome Web Store review is Category B Stage 6." },
    "s5-u11": { status: "repo", title: "11 • Firefox AMO MV3 Extension", paths: ["platforms/browser_extension/manifest.firefox.json"], verify: T("test_phase7_platforms_and_extensions.py"), desc: "VERIFIED_PRIMARY_FACT: Gecko MV3 zip; Mozilla AMO signing is Category B Stage 6." },
    "s5-u12": { status: "repo", title: "12 • Raycast Launcher Extension", paths: ["platforms/raycast_extension/"], verify: T("test_v1_lane3_stores_ci_and_edge.py"), desc: "VERIFIED_PRIMARY_FACT: Commands + AI tools + .tsx archive; Raycast Store PR is Category B Stage 6." },
    "s5-u13": { status: "repo", title: "13 • Tauri v2 Desktop Shell (/Applications + Workspace Split)", paths: ["apps/desktop_shell/src-tauri/", "apps/desktop_shell/src-tauri/src/workspace_paths.rs"], verify: W2, desc: "VERIFIED_PRIMARY_FACT: Read-only /Applications bundle + writable workspace split (21/21 Rust cargo test & clippy -D warnings); signing is Category B Stage 3." },
    "s5-u14": { status: "repo", title: "14 • V5 Glacier OS-Layer & Studio", paths: ["apps/command_center/static/os_layer.html"], verify: T("test_phase22_os_layer_and_tauri_tray.py"), desc: "VERIFIED_PRIMARY_FACT: Adaptive root (/) + /studio on loopback :8432 with PUBLISH_RELEASE &diff_sha256= challenge pinning." },
    "s5-u15": { status: "repo", title: "15 • macOS SwiftUI Verifier HUD", paths: ["apps/verification/macos_desktop/NomosVerifierApp.swift"], verify: T("test_phase11_packaging_zk_desktop_and_studio.py"), desc: "VERIFIED_PRIMARY_FACT: CryptoKit Secure Enclave CompliAheadVerifier.app bundle; Developer ID notarization is Category B Stage 3." },
    "s5-u16": { status: "repo", title: "16 • iOS Companion & Mobile PWA", paths: ["apps/verification/ios_companion/", "apps/verification/mobile_pwa/"], verify: T("test_v1_lane2_mobile_and_transport.py"), desc: "VERIFIED_PRIMARY_FACT: Swift + PWA + zero-LAN ISO 18004 V7-V9 BCH(0x1F25) CA1./CA1P. optical receipts; TestFlight is Category B Stage 4." },
    "s5-u17": { status: "repo", title: "17 • watchOS & Wear OS Companions", paths: ["apps/verification/watchos/", "apps/verification/wearos/"], verify: T("test_v1_lane2_mobile_and_transport.py"), desc: "VERIFIED_PRIMARY_FACT: Swift Enclave + Kotlin StrongBox (org.compliahead.watch) sources; physical watch runs are Category B Stage 4." },
    "s5-u18": { status: "repo", title: "18 • PEP 427 Wheel, Sdist & CI (ubuntu-24.04)", paths: ["scripts/build_release_distributions.py", ".github/workflows/compliahead-release.yml"], verify: T("test_v1_lane3_stores_ci_and_edge.py"), desc: "VERIFIED_PRIMARY_FACT: Reproducible archives with decoupled PyPI OIDC publish; Trusted Publisher upload is Category B Stage 2." },
    "s5-u19": { status: "repo", title: "19 • xAI Grok Build Plugin", paths: ["platforms/grok_plugin/"], verify: T("test_v1_lane3_stores_ci_and_edge.py"), desc: "VERIFIED_PRIMARY_FACT: Grok plugin manifest; install guidance accepts only a pinned 40-character commit SHA." },
    "s5-u20": { status: "repo", title: "20 • Cursor Plugin + cursor:// Deeplink", paths: ["platforms/cursor_plugin/"], verify: T("test_v1_lane3_stores_ci_and_edge.py"), desc: "VERIFIED_PRIMARY_FACT: Cursor rules, skills, and MCP deeplink." },
    "s5-u21": { status: "repo", title: "21 • Windsurf Plugin", paths: ["platforms/windsurf_plugin/"], verify: W2, desc: "VERIFIED_PRIMARY_FACT: Windsurf plugin, brand-synced as manifest 21 of 21." },

    "t1-seal": { status: "repo", track: "track-01", title: "Track 01A: WORM Seal seq_no = 45 -> 46 & v1 CLI", paths: ["bootstrap/cli_v1_commands.py", "bootstrap/fs_file_lock.py", "engine/integrity_ledger.py"], verify: W2, desc: "VERIFIED_PRIMARY_FACT: v1 CLI commands and cross-OS fs_file_lock (POSIX fcntl + win32 msvcrt, plus staged protected-path Win32 lock transforms) serialize ledger and binder writes; the Host Quarantine Integrator seals seq_no = 46. WAVE 3 GA (in this tree, checked by tests/test_v1_wave3_lane*.py and ORACLE_12): win32 TTY/pipe portability and the Owner physical-TTY protected-lock applicator apply_win32_protected_locks.py. PENDING HUMAN CREDENTIALS (its tooling checked by tests/test_v1_nw_lane1..4_*.py): the Owner physical-TTY cutover seq_no = 46 -> 47 is not yet verified in this tree; the chain stays sealed at seq_no = 46 until that ceremony runs." },
    "t1-hooks": { status: "repo", track: "track-01", title: "Track 01B: Clean-Venv OS Daemons & Authority Wiring", paths: ["apps/autopilot/service_manifests.py", "patches/apply_protected_wiring.py"], verify: T("test_v1_lane1_desktop_and_daemon.py"), desc: "VERIFIED_PRIMARY_FACT: launchd / systemd --user / Task Scheduler manifests resolve the virtualenv interpreter; enrolled authority keys are handled without overwrite." },
    "t2-tauri": { status: "repo", track: "track-02", title: "Track 02A: Tauri /Applications Split, Signed Updater & Runtime Stager", paths: ["apps/desktop_shell/src-tauri/src/workspace_paths.rs", "scripts/stage_tauri_runtime.py", "apps/desktop_shell/updater_verifier.py"], verify: W2, desc: "VERIFIED_PRIMARY_FACT: Read-only app bundle + writable workspace split (21/21 offline Rust cargo test & clippy -D warnings), pre-download P-256 signed updater check, and --stage-dir Python runtime stager. WAVE 3 GA (in this tree, checked by tests/test_v1_wave3_lane*.py and ORACLE_12): ./compliahead updater-manifest --build P-256 authority signing, draft GitHub Release SLSA provenance isolation, Homebrew Cask & Winget v1.6.0 manifests." },
    "t2-notary": { status: "external", track: "track-02", title: "Track 02B (Stage 3): Apple Developer ID notarytool & Windows Authenticode", paths: ["scripts/category_b_desktop_notarize.py"], verify: W2, desc: "CATEGORY B EXTERNAL: Stage 3 of the 7-Stage GA Playbook — inside-out Apple Developer ID signing, notarytool submission + stapling, Windows EV/OV Authenticode, and post-staple ES256 latest.json. WAVE 3 IN-REPO PREFLIGHT (in this tree): Homebrew Cask & Winget v1.6.0 manifests and SLSA provenance isolation; owner certificates still sign and notarize." },
    "t3-proj": { status: "repo", track: "track-03", title: "Track 03A: Zero-LAN ISO 18004 V7-V9 CA1./CA1P. & E2EE Companion Relay", paths: ["apps/verification/qr_iso18004.py", "apps/verification/optical_receipt_handoff.py", "cloud/zk_companion_relay.py"], verify: T("test_v1_lane2_mobile_and_transport.py"), desc: "VERIFIED_PRIMARY_FACT: ISO 18004 V7-V9 BCH(0x1F25) optical CA1. receipts and CA1P. payloads bound to diff_sha256, carried over QR or the envelope-encrypted zk_companion_relay (F50 zero-LAN)." },
    "t3-lan": { status: "external", track: "track-03", title: "Track 03B (Stage 4): Physical Enclave / StrongBox Runs & TestFlight / Play", paths: ["apps/verification/ios_companion/", "apps/verification/wearos/"], verify: T("test_v1_lane2_mobile_and_transport.py"), desc: "CATEGORY B EXTERNAL: Stage 4 of the 7-Stage GA Playbook — live biometric dwell tests on physical iPhone, Apple Watch, and Wear OS (org.compliahead.watch) hardware, then TestFlight / Play Console uploads. WAVE 3 IN-REPO PREFLIGHT (in this tree): Apple PrivacyInfo.xcprivacy + RGB-1024 App Store icons (ITMS-91053/ITMS-90717) and Wear OS network_security_config.xml (aapt2)." },
    "t4-ide": { status: "repo", track: "track-04", title: "Track 04A: Grok + Cursor + Windsurf Plugins & Decoupled PyPI OIDC CI", paths: ["platforms/grok_plugin/", "platforms/cursor_plugin/", "platforms/windsurf_plugin/", ".github/workflows/compliahead-release.yml"], verify: W2, desc: "VERIFIED_PRIMARY_FACT: Three IDE/agent plugins, 13 deterministic .nomos42_data/dist/ archives + CompliAheadVerifier.app, and a tag-gated release workflow with decoupled OIDC publish jobs on ubuntu-24.04. WAVE 3 GA (in this tree, checked by tests/test_v1_wave3_lane*.py and ORACLE_12): mcp/compliahead_mcp_server.py, compliahead_* tools and a compliahead-only PyPI console script." },
    "t4-ai": { status: "external", track: "track-04", title: "Track 04B (Stages 1, 2, 5 & 6): Domain, PyPI OIDC, MCP Registry & Stores", paths: ["scripts/category_b_domain_and_store_preflight.py"], verify: W2, desc: "CATEGORY B EXTERNAL: Stage 1 AASA/DAL DNS, Stage 2 PyPI OIDC, Stage 5 DNS-authenticated MCP Registry + compliahead-v23.0.0.mcpb, and Stage 6 VS Code / OpenVSX / Raycast / CWS / AMO store reviews. WAVE 3 IN-REPO PREFLIGHT (in this tree): VS Code .vsix OPC Marketplace <Asset> metadata, MV3 icon32.png and Raycast Store ray lint readiness." },
    "t5-pki": { status: "repo", track: "track-05", title: "Track 05A: Supabase config.toml + WORM/RLS SQL + Body-HMAC Deno Edge RPC", paths: ["cloud/supabase/config.toml", "cloud/supabase/migrations/001_zk_braid_shadow_rls.sql", "cloud/supabase/functions/nomos-cloud-shadow/index.ts", "arena/jcs_and_tsa.py"], verify: W2, desc: "VERIFIED_PRIMARY_FACT: Append-only Postgres WORM/RLS trigger, body-HMAC Edge RPC handler, local Supabase config, and stdlib RFC 3161 .tsr verifier." },
    "t5-edge": { status: "external", track: "track-05", title: "Track 05B (Stages 2 & 7): Wallet Certs, C2PA X.509 & Live Supabase Push", paths: ["apps/verification/qr_and_wallet_pass.py"], verify: T("test_phase17_slice_a_and_mcp_adversarial.py"), desc: "CATEGORY B EXTERNAL: Stage 2 live supabase db push + Edge secrets, and Stage 7 Apple Pass Type ID, Google Wallet issuer, and C2PA Trust List X.509 certificates. WAVE 3 IN-REPO PREFLIGHT (in this tree): PassKit/C2PA X.509 id-kp-documentSigning PKI readiness checks." },
    "t6-feeds": { status: "repo", track: "track-06", title: "Track 06A: Docket, Pinned TSA & Statute Oracles + 12 Zero-Residue Oracles", paths: ["cloud/trademark_docket_oracles.py", "cloud/rfc3161_tsa_client.py", "cloud/https_transport_guard.py", "cloud/statutory_delta_feed.py", "standards/acceptance_oracles/v1_oracles.py"], verify: W2, desc: "VERIFIED_PRIMARY_FACT: COMPLIAHEAD_TRADEMARK_API_KEY docket header plumbing, --pin-endpoint RFC 3161 TSA verification, https_transport_guard SSRF/DNS-rebinding shield, P-256 statute verifier, and 12/12 zero-residue positive + negative acceptance oracles." },
    "t6-audit": { status: "repo", track: "track-06", title: "Track 06B: Zero-Server Single-File Stage-2 Auditor Verifier", paths: ["apps/command_center/static/offline_auditor_verifier.js", "apps/command_center/static/CompliAhead_Stage2_Offline_Auditor_Verifier.html"], verify: T("test_v1_lane4_auditor_tsa_and_oracles.py"), desc: "VERIFIED_PRIMARY_FACT: Browser DecompressionStream + WebCrypto verifier for WORM_CHAIN_SNAPSHOT.json, Merkle roots, P-256 signatures, and derBigInt RFC 3161 .tsr parsing (connect-src 'none'). NEXT-WAVE (VERIFIED_PRIMARY_FACT, staged in this tree, checked by tests/test_v1_nw_lane1..4_*.py): browser Stage-2 full (qx, qy) auditor public-key coordinate pinning." }
  };
  const NODE_DETAILS = Object.freeze(NODE_META);

  const STATUS_LABEL = { repo: "VERIFIED IN REPO", external: "CATEGORY B EXTERNAL" };
  const STATUS_CLASS = { repo: "gate-repo", external: "gate-external" };
  const state = { status: "all", track: "all" };

  const inspBar = document.getElementById("inspector-bar");
  const inspBadge = document.getElementById("insp-badge");
  const inspTitle = document.getElementById("insp-title");
  const inspPath = document.getElementById("insp-path");
  const inspVerify = document.getElementById("insp-verify");
  const inspDesc = document.getElementById("insp-desc");

  function matchesStatus(el) {
    return state.status === "all" || el.getAttribute("data-epistemic") === state.status;
  }

  function applyFilters() {
    document.body.setAttribute("data-status-view", state.status);
    document.querySelectorAll("[data-status-filter]").forEach(function (btn) {
      const active = btn.getAttribute("data-status-filter") === state.status;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });
    document.querySelectorAll(".track-chip").forEach(function (chip) {
      const active = chip.getAttribute("data-track-filter") === state.track;
      chip.classList.toggle("active", active);
      chip.setAttribute("aria-pressed", active ? "true" : "false");
    });
    document.querySelectorAll(".track-card").forEach(function (card) {
      let visible = 0;
      card.querySelectorAll("[data-epistemic]").forEach(function (item) {
        item.hidden = !matchesStatus(item);
        if (!item.hidden) visible += 1;
      });
      const trackOk = state.track === "all" || card.getAttribute("data-track-id") === state.track;
      card.hidden = !(trackOk && visible > 0);
    });
    document.querySelectorAll(".scene-card").forEach(function (scene) {
      const hasMatch = state.status === "all" || scene.querySelectorAll('[data-epistemic="' + state.status + '"]').length > 0;
      scene.hidden = !hasMatch;
    });
    document.querySelectorAll(".arch-node").forEach(function (node) {
      node.setAttribute("tabindex", matchesStatus(node) ? "0" : "-1");
    });
  }

  function setStatus(value) {
    state.status = STATUS_LABEL[value] ? value : "all";
    applyFilters();
  }

  function setTrack(value) {
    state.track = value || "all";
    applyFilters();
  }

  function selectNode(el) {
    if (!el) return;
    const id = el.getAttribute("data-node-id");
    const detail = NODE_DETAILS[id];
    if (!detail) return;
    document.querySelectorAll(".arch-node.selected").forEach(function (n) {
      n.classList.remove("selected");
    });
    el.classList.add("selected");
    const external = detail.status === "external";
    if (inspBar) {
      inspBar.classList.toggle("external-focus", external);
      inspBar.setAttribute("data-epistemic", detail.status);
    }
    if (inspBadge) {
      inspBadge.className = "epistemic-tag " + STATUS_CLASS[detail.status];
      inspBadge.textContent = STATUS_LABEL[detail.status];
    }
    if (inspTitle) inspTitle.textContent = detail.title;
    if (inspPath) inspPath.textContent = detail.paths.join(" + ");
    if (inspVerify) inspVerify.textContent = "$ " + detail.verify;
    if (inspDesc) inspDesc.textContent = detail.desc;
    if (detail.track) setTrack(detail.track);
  }

  document.querySelectorAll(".arch-node").forEach(function (node) {
    node.addEventListener("click", function () { selectNode(node); });
    node.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        selectNode(node);
      }
    });
  });

  document.querySelectorAll(".track-chip").forEach(function (chip) {
    chip.addEventListener("click", function () {
      setTrack(chip.getAttribute("data-track-filter"));
    });
  });

  document.querySelectorAll("[data-status-filter]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      setStatus(btn.getAttribute("data-status-filter"));
    });
  });

  const sceneBtns = document.querySelectorAll(".scene-btn");
  sceneBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      const targetScene = btn.getAttribute("data-scene-choice") || "glacier";
      document.body.setAttribute("data-scene", targetScene);
      sceneBtns.forEach(function (b) {
        b.setAttribute("aria-pressed", b === btn ? "true" : "false");
      });
    });
  });

  const opaqueBtn = document.getElementById("opaque-toggle");
  if (opaqueBtn) {
    opaqueBtn.addEventListener("click", function () {
      const next = document.body.getAttribute("data-opaque") !== "true";
      document.body.setAttribute("data-opaque", next ? "true" : "false");
      opaqueBtn.setAttribute("aria-pressed", next ? "true" : "false");
    });
  }

  const motionBtn = document.getElementById("motion-toggle");
  const reducedQuery = typeof window.matchMedia === "function"
    ? window.matchMedia("(prefers-reduced-motion: reduce)")
    : { matches: false };
  let motionPaused = Boolean(reducedQuery.matches);

  function applyMotionState() {
    document.body.classList.toggle("motion-paused", motionPaused);
    if (motionBtn) {
      motionBtn.setAttribute("aria-pressed", motionPaused ? "true" : "false");
      motionBtn.textContent = motionPaused ? "Resume Motion" : "Pause Motion";
    }
    document.querySelectorAll("svg.atlas-svg").forEach(function (svg) {
      if (typeof svg.pauseAnimations === "function") {
        if (motionPaused) svg.pauseAnimations();
        else svg.unpauseAnimations();
      }
    });
  }

  if (motionBtn) {
    motionBtn.addEventListener("click", function () {
      motionPaused = !motionPaused;
      applyMotionState();
      if (!motionPaused) requestAnimationFrame(drawField);
    });
  }

  if (typeof reducedQuery.addEventListener === "function") {
    reducedQuery.addEventListener("change", function (e) {
      motionPaused = Boolean(e.matches);
      applyMotionState();
      if (!motionPaused) requestAnimationFrame(drawField);
    });
  }

  const canvas = document.getElementById("bg-canvas");
  const ctx = canvas && typeof canvas.getContext === "function" ? canvas.getContext("2d") : null;
  let width = 0;
  let height = 0;
  const particles = [];

  function resizeCanvas() {
    width = window.innerWidth || 1280;
    height = window.innerHeight || 800;
    if (canvas) {
      canvas.width = width;
      canvas.height = height;
    }
  }

  resizeCanvas();
  window.addEventListener("resize", resizeCanvas);

  for (let i = 0; i < 40; i++) {
    particles.push({
      x: (i * 97) % 1280,
      y: (i * 61) % 800,
      vx: ((i % 5) - 2) * 0.14 || 0.11,
      vy: ((i % 3) - 1) * 0.12 || -0.09,
      external: i % 3 === 0
    });
  }

  function drawField() {
    if (!ctx) return;
    ctx.clearRect(0, 0, width, height);
    for (let i = 0; i < particles.length; i++) {
      const p = particles[i];
      if (!motionPaused) {
        p.x = (p.x + p.vx + width) % width;
        p.y = (p.y + p.vy + height) % height;
      }
      ctx.beginPath();
      ctx.arc(p.x, p.y, p.external ? 1.6 : 1.35, 0, Math.PI * 2);
      ctx.fillStyle = p.external ? "rgba(245,197,106,0.40)" : "rgba(198,243,107,0.34)";
      ctx.fill();

      for (let j = i + 1; j < particles.length; j++) {
        const q = particles[j];
        const dx = p.x - q.x;
        const dy = p.y - q.y;
        if (dx * dx + dy * dy < 15500) {
          ctx.beginPath();
          ctx.moveTo(p.x, p.y);
          ctx.lineTo(q.x, q.y);
          ctx.strokeStyle = p.external ? "rgba(245,197,106,0.06)" : "rgba(215,239,251,0.055)";
          ctx.lineWidth = 0.8;
          ctx.stroke();
        }
      }
    }
    if (!motionPaused) requestAnimationFrame(drawField);
  }

  window.CompliAheadAtlas = Object.freeze({ NODE_DETAILS: NODE_DETAILS, state: state, selectNode: selectNode });

  applyFilters();
  applyMotionState();
  drawField();
})();
