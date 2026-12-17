#!/opt/homebrew/bin/python3 -I
"""
Behavioral Verification Suite for Phase 6 — Pillar 4 (`shields/`):
1. Solopreneur 6-Shield Suite + 6 Regional SMB Packs + WCAG 2.2 AA Prompt-to-Alt (`solopreneur_smb_shield.py`)
2. 10-Plane Inescapable Omni-Shadow + <=448KB Sparse I-Frame + Mirror-Invariant ISCC + NLE Hot-Swap + Billing Time-Travel (`ambient_shadow_engine.py`, `shadow_daemon.py`)
3. Creator SampleShield (`Remotion`/`ComfyUI`) + USCO Human Authorship + CFO Anti-Deepfake Wire Guard (`creator_and_authorship.py`)
4. Brand/Phonetic 21-Feature Articulatory IPA + Soundex/Metaphone/MRA + Homoglyph Trademark Engine (`ip_trademark_engine.py`)
5. Dynamic Legal-as-Code `/terms` & `/privacy` Sync Gate (`legal_policy_sync_gate.py`)
6. Generalized 3-Tier On-Device Local SLM Semantic Privacy Firewall (`on_device_slm_firewall.py`)
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from readiness.verifier import ast_anti_stub_violations
from shields import (
    LocalSemanticPrivacyFirewall,
    PrivacyFirewallFilter,
    audit_and_autofix_wcag_html,
    certify_usco_human_authorship,
    compute_mirror_invariant_iscc,
    correlate_shadow_planes,
    evaluate_brand_trademark_clearance,
    evaluate_smb_industry_pack,
    generate_macos_launchd_plist,
    hotswap_nle_timeline_assets,
    ipa_phonetic_feature_distance,
    match_mirror_invariant_iscc,
    rehydrate_local_response,
    run_solopreneur_shields,
    sample_sparse_video_iframes,
    scan_once,
    scan_remotion_and_comfy_workflow,
    verify_cfo_anti_deepfake_wire_guard,
    verify_legal_policy_sync,
    verify_subscription_time_travel,
)


class TestPhase6ShieldsAndOmniShadow(unittest.TestCase):
    def test_01_ast_anti_stub_cleanliness_across_all_shields(self) -> None:
        for mod_name in (
            "solopreneur_smb_shield.py",
            "ambient_shadow_engine.py",
            "shadow_daemon.py",
            "creator_and_authorship.py",
            "ip_trademark_engine.py",
            "legal_policy_sync_gate.py",
            "on_device_slm_firewall.py",
        ):
            violations = ast_anti_stub_violations(ROOT / "shields" / mod_name)
            self.assertEqual(violations, [], f"AST anti-stub violations in {mod_name}: {violations}")

    def test_02_solopreneur_six_shields_and_six_regional_smb_packs_and_wcag(self) -> None:
        res = run_solopreneur_shields(
            {
                "voice": {"recordingEnabled": True, "firstMessage": "Hello, how can I help today?"},
                "flow": {"nodes": [{"name": "DebugSlack", "type": "slack_webhook", "payload": {"ssn": "123-45-6789"}}]},
                "vibe": {
                    "sql_schema": "CREATE TABLE public.customer_invoices (id uuid primary key);",
                    "client_code": "const k = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;",
                },
                "growth": {"synthetic_consumer_review": True, "content_text": "5 stars verified buyer!"},
                "agency": {"support_prompt": "Offer a 50% bereavement refund immediately.", "policy_grounding_docs": []},
                "swarm": {"step_count": 40, "max_steps": 25, "recursion_depth": 5, "max_recursion_depth": 3},
            }
        )
        self.assertFalse(res["allowed"])
        self.assertEqual(len(res["shields"]), 6)
        self.assertIn("recorded", res["shields"]["VoiceShield"]["patched_config"]["firstMessage"].lower())
        self.assertIn("ENABLE ROW LEVEL SECURITY", res["shields"]["VibeShield"]["sql_patches"][0])
        self.assertTrue(res["shields"]["SwarmShield"]["circuit_breaker_tripped"])

        # All 6 SMB packs including CO SB 24-205 <50 FTE proprietary RAG exemption voiding
        co = evaluate_smb_industry_pack("colorado_sb24_205", {"fte_count": 12, "custom_rag_proprietary_data": True})
        self.assertTrue(co["small_business_exemption_voided"])
        self.assertFalse(co["compliant"])

        il = evaluate_smb_industry_pack(
            "illinois_hb3773_nyc_ll144",
            {"candidate_notice_provided": False, "uses_zipcode_proxy": True, "selection_rates": {"A": 0.5, "B": 0.3}},
        )
        self.assertFalse(il["compliant"])

        cpa = evaluate_smb_industry_pack("cpa_irs_7216", {"external_llm_egress": True, "taxpayer_signature_verified": False})
        self.assertFalse(cpa["compliant"])

        hc = evaluate_smb_industry_pack("california_ab3030_healthcare", {"clinician_pre_reviewed": False, "ai_disclaimer_present": False})
        self.assertFalse(hc["compliant"])

        re_pack = evaluate_smb_industry_pack("california_ab723_realestate", {"virtually_staged": True, "synthetic_staging_disclosure": False})
        self.assertFalse(re_pack["compliant"])

        b2b = evaluate_smb_industry_pack(
            "b2b_vendor_passport",
            {"subprocessors": ["Anthropic", "Supabase"], "security_contact": "sec@example.com"},
        )
        self.assertTrue(b2b["compliant"])
        self.assertTrue(b2b["passport"]["passport_id"].startswith("NOMOS-PASSPORT-"))

        # WCAG 2.2 AA Prompt-to-Alt auto-fixer
        raw_html = '<html><body><button style="width:16px;height:16px"></button><input name="q"><img src="hero.png"></body></html>'
        wcag = audit_and_autofix_wcag_html(raw_html, prompt_registry={"hero.png": "Minimalist isometric sovereign vault illustration --ar 16:9"})
        self.assertFalse(wcag["compliant_before"])
        self.assertTrue(wcag["compliant_after"], f"WCAG after check failed: {wcag}")
        self.assertIn('lang="en"', wcag["fixed_html"])
        self.assertIn("sovereign vault", wcag["fixed_html"])

    def test_03_omnishadow_sparse_iframes_mirror_iscc_nle_hotswap_and_time_travel(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            big_mp4 = Path(tmp) / "render_large.mp4"
            # Create a 2 MiB file (> 448 KiB) with C2PA & Suno markers
            payload = (b"A" * 524_288) + b"suno-free-nc" + (b"B" * 1_572_864) + b"c2pa"
            big_mp4.write_bytes(payload)
            sp = sample_sparse_video_iframes(big_mp4)
            self.assertTrue(sp["within_448kb_budget"])
            self.assertLessEqual(sp["bytes_read"], 448 * 1024)

            # Mirror-invariant 64-bit 2D-DCT ISCC: horizontally flipped 16x16 frame must match with distance 0!
            frame_orig = [[float((r * 17 + c * 31) % 256) for c in range(16)] for r in range(16)]
            frame_flipped = [list(reversed(row)) for row in frame_orig]
            sig_orig = compute_mirror_invariant_iscc(frame_orig)
            sig_flip = compute_mirror_invariant_iscc(frame_flipped)
            cmp_res = match_mirror_invariant_iscc(sig_orig, sig_flip)
            self.assertTrue(cmp_res["matched"])
            self.assertEqual(cmp_res["min_hamming_distance"], 0)

            # CapCut draft_content.json & Final Cut .fcpxml NLE timeline hot-swapper preserving timings
            capcut_json = json.dumps(
                {
                    "materials": {"audios": [{"id": "a1", "path": "/tmp/track_free.mp3", "license": "suno-free-nc"}]},
                    "tracks": [{"segments": [{"id": "seg1", "target_timerange": {"start": 0, "duration": 5000000}}]}],
                }
            )
            swapped = hotswap_nle_timeline_assets(
                capcut_json,
                {"/tmp/track_free.mp3": {"license": "suno-free-nc", "commercial_replacement_path": "/tmp/track_pro.mp3"}},
            )
            self.assertEqual(swapped["swapped_count"], 1)
            self.assertIn("/tmp/track_pro.mp3", swapped["updated_content"])
            self.assertEqual(swapped["preserved_timings"][0]["target_timerange"]["duration"], 5000000)

            # Billing Time-Travel Oracle: asset created Tuesday on free tier, Pro paid Friday -> BLOCKED!
            tt_block = verify_subscription_time_travel(
                {"vendor": "suno", "asset_id": "stem_tuesday", "created_at": "2026-10-20T12:00:00Z", "seed": 42, "tempo_bpm": 124},
                [{"vendor": "suno", "invoice_id": "INV-FRI-PRO", "paid": True, "commercial_rights": True, "period_start": "2026-10-23T00:00:00Z", "period_end": "2026-11-23T00:00:00Z"}],
            )
            self.assertFalse(tt_block["allowed_for_commercial"])
            self.assertEqual(tt_block["violation_code"], "F47_RETROACTIVE_SUBSCRIPTION_LAUNDERING_BLOCKED")
            self.assertEqual(tt_block["structure_locked_rerender_spec"]["preserve_seed"], 42)

            # PrivacyFirewallFilter + 10-plane correlation + ShadowDaemon + launchd plist
            fw = PrivacyFirewallFilter("salt-123")
            corr = correlate_shadow_planes(
                {
                    "raw_events": [
                        {"category": "private_browsing", "ai_origin": False, "filename": "bank.pdf"},
                        {"category": "media_download", "ai_origin": True, "filename": "beat.mp3", "ai_vendor": "suno", "license_id": "suno-free-nc"},
                    ],
                    "tls_sni_sightings": [{"sni_host": "cdn.suno.com", "declared_in_manifest": False}],
                    "social_prepublish": {"platform": "youtube", "target_visibility": "monetized", "synthetic_disclosure_enabled": False, "has_nc_taint": True},
                },
                firewall=fw,
            )
            self.assertFalse(corr["publish_allowed"])
            self.assertEqual(corr["dropped_private_events"], 1)

            daemon_rep = scan_once([tmp])
            self.assertGreaterEqual(daemon_rep["inspected_media_count"], 1)
            plist_xml = generate_macos_launchd_plist(workspace_root=ROOT, watch_dirs=[tmp])
            self.assertIn("org.nomos42.omnishadow", plist_xml)
            self.assertIn("-I", plist_xml)

    def test_04_sampleshield_usco_human_authorship_and_cfo_wire_guard(self) -> None:
        ss = scan_remotion_and_comfy_workflow(
            remotion_source='export const Comp = () => <Audio src="suno_v3_free_beat.mp3" />;',
            comfy_workflow={"1": {"class_type": "UNETLoader", "inputs": {"unet_name": "flux1-dev-bfl-nc-1.0.safetensors"}}},
            commercial_render=True,
        )
        self.assertGreaterEqual(len(ss["findings"]), 2)

        # USCO Human Authorship: pure prompt/seed reroll fails; substantive selection + arrangement + modification passes
        usco_fail = certify_usco_human_authorship(
            [{"action": "prompt_submission", "actor": "human"}, {"action": "seed_reroll", "actor": "human"}],
            work_title="Pure Prompt Image",
        )
        self.assertFalse(usco_fail["registrable_human_authorship"])

        usco_pass = certify_usco_human_authorship(
            [
                {"action": "txt2img_unmodified", "actor": "ai", "target_layer": "bg_raw"},
                {"action": "editorial_selection", "actor": "human", "duration_sec": 60, "target_layer": "take_4"},
                {"action": "spatial_layer_compositing", "actor": "human", "duration_sec": 120, "target_layer": "scene_master"},
                {"action": "manual_inpainting_mask", "actor": "human", "duration_sec": 180, "target_layer": "fg_subject"},
            ],
            ai_material_disclaimed=True,
            work_title="Composite Film Scene",
        )
        self.assertTrue(usco_pass["registrable_human_authorship"])
        self.assertTrue(bool(usco_pass["certificate_sha256"]))

        # CFO Anti-Deepfake Wire Guard: Zoom urgency override blocked; hardware dual-quorum + live biometric passes
        wire_bad = verify_cfo_anti_deepfake_wire_guard(
            {"origin_channel": "zoom_video", "requester_id": "ceo", "confidential_executive_override": True, "approvals": []}
        )
        self.assertFalse(wire_bad["authorized"])

        wire_ok = verify_cfo_anti_deepfake_wire_guard(
            {
                "origin_channel": "erp_portal",
                "requester_id": "controller_1",
                "approvals": [
                    {"signer_id": "cfo_2", "channel_type": "out_of_band_hardware_webauthn", "hardware_key_attested": True, "cryptographic_signature": "sig_cfo_hardware_0001", "human_dwell_ms": 2100},
                    {"signer_id": "treasurer_3", "channel_type": "out_of_band_hardware_webauthn", "hardware_key_attested": True, "cryptographic_signature": "sig_trs_hardware_0002", "human_dwell_ms": 1950},
                ],
                "live_biometric_challenge": {"nonce_matched": True, "liveness_score": 0.97, "challenge_latency_ms": 2400},
            }
        )
        self.assertTrue(wire_ok["authorized"])

    def test_05_trademark_articulatory_ipa_homoglyph_and_legal_policy_sync(self) -> None:
        # Phonetic collision ("Klaud" vs "Claude") & Cyrillic homoglyph ("O\u0440enAI" with Cyrillic 'р') caught; internal code ignored
        self.assertLessEqual(ipa_phonetic_feature_distance("Klaud", "Claude"), 0.14)
        tm_bad = evaluate_brand_trademark_clearance(
            {
                "package.json": json.dumps({"name": "klaud-assistant"}),
                "README.md": "# O\u0440enAI Studio\n",
                "src/internal.py": "openai_helper_var = 1\n",
            }
        )
        self.assertFalse(tm_bad["cleared"])
        codes = {f["code"] for f in tm_bad["findings"]}
        self.assertIn("F10_PHONETIC_OR_ORTHOGRAPHIC_TRADEMARK_CONFLICT", codes)
        self.assertIn("F10_HOMOGLYPH_TRADEMARK_SPOOF", codes)

        tm_good = evaluate_brand_trademark_clearance({"package.json": json.dumps({"name": "zephyr-ledger-grid"})})
        self.assertTrue(tm_good["cleared"])

        # Dynamic Legal-as-Code sync gate
        sync_bad = verify_legal_policy_sync(
            {"app.py": "import anthropic\nimport qdrant_client\n"},
            {"privacy": "We respect privacy.", "terms": "Standard terms."},
        )
        self.assertFalse(sync_bad["deployment_allowed"])

        sync_good = verify_legal_policy_sync(
            {"app.py": "import anthropic\nimport qdrant_client\n"},
            {
                "privacy": "We process prompts with Anthropic and store vector embeddings in qdrant_client.",
                "terms": "Service terms.",
                "subprocessors": "Anthropic, qdrant_client",
                "ai-disclosure": "Responses are generated by Anthropic Claude models.",
            },
        )
        self.assertTrue(sync_good["deployment_allowed"], f"Unexpected legal sync findings: {sync_good['findings']}")

    def test_06_generalized_3_tier_on_device_slm_privacy_firewall_zero_fixture_strings(self) -> None:
        # Verify 0 hardcoded person/project fixture literals exist in on_device_slm_firewall.py source
        fw_src = (ROOT / "shields" / "on_device_slm_firewall.py").read_text(encoding="utf-8")
        for novel_entity in ("Dr. Kavita Subramanian", "Operation Obsidian Horizon", "Xk9_mP4vQ8zR2wL7nJ5tY3b"):
            self.assertNotIn(novel_entity, fw_src)

        fw = LocalSemanticPrivacyFirewall()
        prompt = (
            "Draft memo for my oncologist Dr. Kavita Subramanian regarding stealth program Operation Obsidian Horizon, "
            "contact kavita.s@clinic.example, token Xk9_mP4vQ8zR2wL7nJ5tY3b."
        )
        scrubbed = fw.inspect_and_scrub(prompt)
        self.assertTrue(scrubbed["contains_sensitive_data"])
        self.assertTrue(scrubbed["android_aicore_spec_valid"])
        self.assertNotIn("Kavita Subramanian", scrubbed["redacted_text"])
        self.assertNotIn("Operation Obsidian Horizon", scrubbed["redacted_text"])
        self.assertNotIn("kavita.s@clinic.example", scrubbed["redacted_text"])
        self.assertNotIn("Xk9_mP4vQ8zR2wL7nJ5tY3b", scrubbed["redacted_text"])

        # Local rehydration restores exact entities on-device
        restored = rehydrate_local_response(scrubbed["redacted_text"], scrubbed["local_rehydration_vault"])
        self.assertEqual(restored, prompt)

    def test_07_adversarial_nan_wcag_multi_input_xml_entity_bomb_and_nested_rehydration(self) -> None:
        from shields.ambient_shadow_engine import hotswap_nle_timeline_assets
        from shields.on_device_slm_firewall import AndroidAICoreGeminiNanoBridge
        from shields.solopreneur_smb_shield import run_swarm_shield

        # 1. NaN bypasses rejected across SwarmShield, SMB fairness pack, CFO Wire Guard, and AICore temperature
        self.assertTrue(run_swarm_shield({"spend_usd": float("nan")})["circuit_breaker_tripped"])
        smb_nan = evaluate_smb_industry_pack(
            "illinois_hb3773_nyc_ll144",
            {"candidate_notice_provided": True, "selection_rates": {"group_a": float("nan"), "group_b": 0.5}},
        )
        self.assertFalse(smb_nan["compliant"])
        wire_nan = verify_cfo_anti_deepfake_wire_guard(
            {
                "requester_id": "exec1",
                "approvals": [
                    {"signer_id": "s1", "channel_type": "out_of_band_hardware_webauthn", "hardware_key_attested": True, "cryptographic_signature": "x" * 24, "human_dwell_ms": float("nan")},
                    {"signer_id": "s2", "channel_type": "out_of_band_hardware_webauthn", "hardware_key_attested": True, "cryptographic_signature": "y" * 24, "human_dwell_ms": 2000.0},
                ],
                "live_biometric_challenge": {"nonce_matched": True, "liveness_score": float("nan"), "challenge_latency_ms": 500.0},
            }
        )
        self.assertFalse(wire_nan["authorized"])
        bad_aicore = AndroidAICoreGeminiNanoBridge.build_aicore_spec()
        bad_aicore["temperature"] = float("nan")
        self.assertFalse(AndroidAICoreGeminiNanoBridge.validate_aicore_config(bad_aicore))

        # 2. WCAG fixes ALL unlabeled text/email inputs while preserving <input type="hidden">
        wcag = audit_and_autofix_wcag_html(
            '<html lang="en"><form><input type="hidden" name="csrf" value="abc"><input type="text" name="first"><input type="email" name="mail"></form></html>'
        )
        self.assertFalse(wcag["compliant_before"])
        self.assertTrue(wcag["compliant_after"])
        self.assertIn('<input type="hidden" name="csrf" value="abc">', wcag["fixed_html"])
        self.assertEqual(wcag["fixed_html"].count('aria-label="Form input"'), 2)

        # 3. XML Billion-Laughs / DTD entity expansion blocked in FCPXML and Info.plist; malformed package.json graceful
        entity_bomb = '<?xml version="1.0"?><!DOCTYPE fcpxml [<!ENTITY lol "boom">]><fcpxml>&lol;</fcpxml>'
        with self.assertRaises(ValueError):
            hotswap_nle_timeline_assets(entity_bomb, {}, timeline_format="fcpxml")
        with self.assertRaises(ValueError):
            evaluate_brand_trademark_clearance({"Info.plist": '<!DOCTYPE plist [<!ENTITY x "y">]><plist/>'})
        graceful = evaluate_brand_trademark_clearance({"package.json": "{corrupt_json", "README.md": "# Zephyr Safe Grid\n"})
        self.assertTrue(graceful["cleared"])

        # 4. Multi-pass reverse rehydration handles nested placeholders cleanly
        nested_vault = {
            "[REDACTED_INNER_1]": "secret@domain.example",
            "[REDACTED_OUTER_2]": "contact [REDACTED_INNER_1] immediately",
        }
        self.assertEqual(
            rehydrate_local_response("Action: [REDACTED_OUTER_2].", nested_vault),
            "Action: contact secret@domain.example immediately.",
        )


if __name__ == "__main__":
    unittest.main()
