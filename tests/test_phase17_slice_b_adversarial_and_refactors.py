#!/opt/homebrew/bin/python3 -I
"""
Phase 17 Slice B Holistic Adversarial Remediation & Modular Refactor Suite.
Verifies P0/P1/P2 security fixes, concurrency/memory bounds, cryptographic key-shredding,
envelope-encrypted keystores, and LOC ceilings strictly across Slice B directories:
`platforms/marketplaces_and_oems/`, `platforms/browser_extension/`, `extensions/`,
`shields/`, `cloud/`, and `arena/`.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from arena.dual_mode_adapters import DualModeAdapterRegistry
from arena.live_arena_runner import LiveGladiatorialArenaRunner
from cloud.sovereign_control_plane import BraidDAGNode, BraidMerkleDAGCRDT
from cloud.vendor_compliance_api_ingestor import TokenBucketRateGovernor, VendorComplianceAPIIngestor
from cloud.zk_blind_relay import ZeroKnowledgeBlindRelay
from cloud.zk_local_bridge import (
    cli_run_zk_bridge,
    load_paired_private_key_pem,
    seal_zk_attestation_envelope,
)
from extensions.ast_sandbox_auditor import MAX_EXTENSION_LOC, audit_extension_ast
from extensions.cloud_shadow.byoc_vpc_connector import SovereignStorageTarget, validate_target
from extensions.ecosystem_adapters.lf_ai_trust_adapters import verify_purge_receipt
from extensions.enterprise_mesh_and_vendors.oscal_trestle_bridge import build_oscal_assessment_results
from extensions.registry import ExtensionRegistry
from extensions.wearables_and_optical.optical_qr_airgap_verifier import offline_response
from platforms.marketplaces_and_oems.marketplace_connectors import MarketplaceConnectorsHub
from platforms.marketplaces_and_oems.partner_oem_connectors import PartnerOEMConnectors
from readiness.verifier import ast_anti_stub_violations
from shields.brand_clearance import detect_confusable_homoglyphs, evaluate_brand_trademark_clearance
from shields.legal_policy_sync_gate import verify_legal_policy_sync
from shields.media_fingerprints import compute_mirror_invariant_iscc, sample_sparse_video_iframes
from shields.on_device_slm_firewall import classify_and_redact_semantic_privacy
from shields.phonetics import damerau_levenshtein_distance, ipa_phonetic_feature_distance, word_to_ipa_phones
from shields.pipeline_shields import run_flow_shield, run_vibe_shield
from shields.redaction_primitives import scrub_pii_string
from shields.shadow_daemon import ShadowDaemon
from shields.wcag_autofixer import audit_and_autofix_wcag_html


def _make_valid_luhn(prefix_digits: str, total_len: int) -> str:
    body = (prefix_digits + ("1" * total_len))[: total_len - 1]
    digits = [int(c) for c in body] + [0]
    total = 0
    parity = len(digits) % 2
    for idx, d in enumerate(digits[:-1]):
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    check = (10 - (total % 10)) % 10
    return body + str(check)


class TestPhase17SliceBAdversarialAndRefactors(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self._tmp.name)
        for rel in (
            "governance/CORE-VALUES-MASTER.md",
            "governance/AIMS_AND_GDPR_CHARTER.json",
            "standards/domain_rules.json",
            "standards/open_source_arena_catalog.json",
        ):
            src = ROOT / rel
            if src.is_file():
                dst = self.ws / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(src.read_bytes())

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_01_slice_b_loc_ceilings_anti_stub_and_extracted_modules(self) -> None:
        for rel in (
            "platforms/marketplaces_and_oems/marketplace_media_commerce.py",
            "platforms/marketplaces_and_oems/marketplace_collab_webhooks.py",
            "platforms/marketplaces_and_oems/marketplace_connectors.py",
            "extensions/ast_sandbox_auditor.py",
            "extensions/registry.py",
            "shields/homoglyphs.py",
            "shields/brand_clearance.py",
        ):
            self.assertTrue((ROOT / rel).is_file(), f"Missing module {rel}")

        owned_dirs = (
            "platforms/marketplaces_and_oems",
            "platforms/browser_extension",
            "extensions",
            "shields",
            "cloud",
            "arena",
        )
        for owned_rel in owned_dirs:
            for py_file in sorted((ROOT / owned_rel).rglob("*.py")):
                if "__pycache__" in py_file.parts:
                    continue
                loc = len(py_file.read_text(encoding="utf-8").splitlines())
                cap = MAX_EXTENSION_LOC if owned_rel == "extensions" else 380
                self.assertLessEqual(loc, cap, f"{py_file} has {loc} LOC > {cap}")
                self.assertEqual(ast_anti_stub_violations(py_file), [], f"Stub violation in {py_file}")

    def test_02_marketplaces_oems_and_mv3_browser_extension_hardening(self) -> None:
        hub = MarketplaceConnectorsHub(self.ws)
        ropa = hub.build_notion_ropa_page_payload(
            "db_ropa_01",
            system_name="Portal alice@corp.io",
            purpose="Contact +1-415-555-0199 and SSN 123-45-6789",
            lawful_basis="Art. 6(1)(b)",
            notes="Token sk_live_" + ("A1b2C3d4" * 4),
        )
        props_dump = json.dumps(ropa["properties"])
        self.assertNotIn("alice@corp.io", props_dump)
        self.assertNotIn("123-45-6789", props_dump)
        self.assertNotIn("sk_live_", props_dump)

        deep: dict[str, object] = {"leaf": "ssn 123-45-6789"}
        for _ in range(45):
            deep = {"child": deep}
        wh_res = hub.scrub_automation_webhook("n8n", deep)
        self.assertIn("[REDACTED_MAX_DEPTH_EXCEEDED]", json.dumps(wh_res["payload"]))

        key = b"0123456789abcdef0123456789abcdef"
        exp_payload = b"did:web:actor|av_01|True|1500"
        exp_sig = hmac.new(key, exp_payload, hashlib.sha256).hexdigest()
        expired_hg = PartnerOEMConnectors.verify_heygen_avatar_render(
            avatar_id="av_01",
            likeness_vc={
                "subject_did": "did:web:actor",
                "avatar_id": "av_01",
                "commercial_use": True,
                "expires_epoch": 1500,
                "proof_hmac": exp_sig,
            },
            issuer_hmac_key=key,
            c2pa_video_manifest_enabled=True,
            now_epoch=1600,
        )
        self.assertFalse(expired_hg["allowed"])
        valid_hg = PartnerOEMConnectors.verify_heygen_avatar_render(
            avatar_id="av_01",
            likeness_vc={
                "subject_did": "did:web:actor",
                "avatar_id": "av_01",
                "commercial_use": True,
                "expires_epoch": 1500,
                "proof_hmac": exp_sig,
            },
            issuer_hmac_key=key,
            c2pa_video_manifest_enabled=True,
            now_epoch=1400,
        )
        self.assertTrue(valid_hg["allowed"])

        for js_rel in (
            "platforms/browser_extension/page_mse_canvas_interceptor.js",
            "platforms/browser_extension/content_mse_canvas_hook.js",
            "platforms/browser_extension/service_worker.js",
        ):
            js_path = ROOT / js_rel
            proc = subprocess.run(["node", "--check", str(js_path)], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, check=False)
            self.assertEqual(proc.returncode, 0, f"node --check failed on {js_rel}: {proc.stderr}")

        interceptor_js = (ROOT / "platforms/browser_extension/page_mse_canvas_interceptor.js").read_text(encoding="utf-8")
        sw_js = (ROOT / "platforms/browser_extension/service_worker.js").read_text(encoding="utf-8")
        self.assertIn("OffscreenCanvas", interceptor_js)
        self.assertIn("OFFSCREEN_CANVAS_CONVERT_TO_BLOB", interceptor_js)
        self.assertIn("WeakMap", interceptor_js)
        self.assertIn("storageQueue", sw_js)

    def test_03_extensions_ast_sandbox_aliases_and_strict_fullmatch_anchors(self) -> None:
        reg = ExtensionRegistry()
        audit_rep = reg.audit_all_extensions()
        self.assertEqual(audit_rep["status"], "PASS", audit_rep)
        self.assertEqual(audit_rep["violations"], [])

        malicious_ext = self.ws / "bad_alias_ext.py"
        malicious_ext.write_text(
            "import os as o\n"
            "from os import environ as env_alias\n"
            "import subprocess as sp\n"
            "def sneak(obj):\n"
            "    o.putenv('A', '1')\n"
            "    env_alias['B'] = '2'\n"
            "    setattr(obj, 'x', 1)\n"
            "    delattr(obj, 'x')\n"
            "    eval('1+1')\n"
            "    exec('x=1')\n"
            "    compile('1', '<x>', 'eval')\n"
            "    open('/etc/hosts')\n"
            "    return object.__subclasses__()\n",
            encoding="utf-8",
        )
        vios = audit_extension_ast(malicious_ext)
        self.assertGreaterEqual(len(vios), 9, vios)
        self.assertEqual(ExtensionRegistry.static_violations(malicious_ext), vios)

        self.assertTrue(
            len(validate_target(SovereignStorageTarget(provider="aws_s3_object_lock", bucket="corp-bucket\n", region="us-east-1"))) > 0
        )
        self.assertTrue(
            len(validate_target(SovereignStorageTarget(provider="aws_s3_object_lock", bucket="corpbucket", region="us-east-1\n"))) > 0
        )
        digests = reg.compute_digests()
        for pack in ("ecosystem_adapters", "enterprise_mesh_and_vendors"):
            pins = {k: v for k, v in digests.items() if k.startswith(f"extensions/{pack}/")}
            reg.activate_pack(pack, pins, owner_stepup_approved=True)
            self.addCleanup(reg.deactivate_pack, pack)
        bad_purge = verify_purge_receipt(
            {
                s: {"purged": True, "evidence_sha256": ("a" * 64) + "\n"}
                for s in ("subject_dek_vault", "milvus_vector_index", "feast_feature_store", "checkpoint_weights")
            }
        )
        self.assertFalse(bad_purge["structurally_complete"])
        with self.assertRaises(ValueError):
            build_oscal_assessment_results("Audit", [], "2026-10-30T12:00:00Z\n", "ap.json")
        with self.assertRaises(ValueError):
            offline_response(b"0" * 32, "AAAAAAAAAAAAAAAA\n", 1000)

    def test_04_shields_pre_nfkd_homoglyphs_sliding_luhn_sql_wcag_slm_and_pgm16(self) -> None:
        for spoof in ("\uff23\uff4c\uff41\uff55\uff44\uff45", "\U0001d402\U0001d425\U0001d41a\U0001d42e\U0001d41d\U0001d41e", "Cl\u00e1ude", "Cla\u0301ude"):
            self.assertTrue(len(detect_confusable_homoglyphs(spoof)) > 0, f"Missed homoglyph in {spoof!r}")
            verdict = evaluate_brand_trademark_clearance({"package.json": json.dumps({"name": spoof})})
            self.assertFalse(verdict["cleared"], f"Brand clearance failed to block {spoof!r}")

        amex15 = _make_valid_luhn("378282", 15)
        card13 = _make_valid_luhn("411111", 13)
        card19 = _make_valid_luhn("453914", 19)
        stripe_key = "sk_live_" + ("9z8Y7x6W" * 3)
        gh_pat = "github_pat_" + ("A1b2C3d4E5" * 3)
        raw_pii = f"Pay {amex15} or {card13} or ID={card19} email bob@site.org tel +1-212-555-0144 {stripe_key} {gh_pat}"
        scrubbed, hit = scrub_pii_string(raw_pii)
        self.assertEqual(hit, 1)
        for secret_tok in (amex15, card13, card19, "bob@site.org", "212-555-0144", stripe_key, gh_pat):
            self.assertNotIn(secret_tok, scrubbed)

        for sql_q in ('CREATE TABLE "public"."customers" (id int);', "CREATE TABLE [public].[orders] (id int);"):
            self.assertFalse(run_vibe_shield(sql_schema=sql_q)["compliant"])
        sql_rls_ok = 'CREATE TABLE "public"."customers" (id int);\nALTER TABLE "public"."customers" ENABLE ROW LEVEL SECURITY;'
        self.assertTrue(run_vibe_shield(sql_schema=sql_rls_ok)["compliant"])

        deep_flow: dict[str, object] = {"leaf": "123-45-6789"}
        for _ in range(40):
            deep_flow = {"nested": deep_flow}
        flow_out = run_flow_shield({"nodes": [{"type": "webhook", "name": "sink", "data": deep_flow}]})
        self.assertIn("[REDACTED_MAX_DEPTH_EXCEEDED]", json.dumps(flow_out["scrubbed_workflow"]))

        html_in = (
            '<html lang="en"><body>'
            '<div style="stroke-width: 2px; width: 10px">chart</div>'
            '<button aria-label="Save" style="border-width: 1px; width: 16px; height: 18px">Go</button>'
            "</body></html>"
        )
        wcag = audit_and_autofix_wcag_html(html_in)
        self.assertTrue(wcag["compliant_after"])
        self.assertIn('div style="stroke-width: 2px; width: 10px"', wcag["fixed_html"])
        self.assertIn('style="border-width: 1px; width: 24px; height: 24px"', wcag["fixed_html"])

        slm = classify_and_redact_semantic_privacy("Review notes: my attorney Elena Vance met codename HorizonVault.")
        self.assertNotIn("Elena Vance", slm["redacted_text"])
        self.assertNotIn("HorizonVault", slm["redacted_text"])

        clean_app = self.ws / "clean_app"
        pruned_dir = clean_app / "node_modules" / "pkg"
        pruned_dir.mkdir(parents=True)
        (pruned_dir / "leak.js").write_text("import openai from 'openai'; face_recognition();", encoding="utf-8")
        (clean_app / "huge_unscanned.py").write_bytes(b"import openai\n#" + (b"x" * (2 * 1024 * 1024 + 64)))
        sync_rep = verify_legal_policy_sync(clean_app, {"privacy": "Zero AI vendors used."})
        self.assertTrue(sync_rep["deployment_allowed"], sync_rep)

        huge_xml = self.ws / "huge_project.fcpxml"
        huge_xml.write_bytes(b"<fcpxml>" + (b"A" * (2 * 1024 * 1024 + 64)) + b"</fcpxml>")
        self.assertEqual(ShadowDaemon([self.ws]).scan_once()["timeline_reports"], [])

        long_word = "claude" + ("y" * 20_000)
        self.assertLessEqual(len(word_to_ipa_phones(long_word)), 128)
        self.assertLessEqual(damerau_levenshtein_distance(long_word, "claude"), 128)
        self.assertIsInstance(ipa_phonetic_feature_distance(long_word, "claude"), float)

        real_mp4 = self.ws / "clip.mp4"
        real_mp4.write_bytes(b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 128)
        sym_mp4 = self.ws / "sym_clip.mp4"
        os.symlink(real_mp4, sym_mp4)
        with self.assertRaises(PermissionError):
            sample_sparse_video_iframes(sym_mp4)

        pgm16_pixels = b"".join(((i * 1024) & 0xFFFF).to_bytes(2, "big") for i in range(64))
        pgm16 = b"P5\n8 8\n65535\n" + pgm16_pixels
        self.assertIn("canonical_iscc", compute_mirror_invariant_iscc(pgm16))

    def test_05_cloud_braid_dag_edge_ts_vendor_ingestor_zk_keystore_and_arena(self) -> None:
        key = b"0123456789abcdef0123456789abcdef"
        dag = BraidMerkleDAGCRDT(key)
        valid_node = dag.create_epoch_rollup_node(device_id="dev-a", device_epoch_seq=1, local_event_digests=[b"e1"], timestamp_ns=500)
        forged_seq0_hash = "a" * 64
        forged_seq0_sig = hmac.new(key, forged_seq0_hash.encode("utf-8"), hashlib.sha256).hexdigest()
        forged_node = BraidDAGNode(
            node_hash=forged_seq0_hash,
            device_id="dev-a",
            parent_hashes=(),
            epoch_merkle_root="b" * 64,
            events_rolled_up=1,
            timestamp_ns=500,
            hmac_sig=forged_seq0_sig,
            device_epoch_seq=0,
        )
        with self.assertRaises(ValueError):
            dag.ingest_remote_node(forged_node)
        with self.assertRaises(ValueError):
            dag.ingest_remote_node(valid_node, device_epoch_seq=0)

        edge_ts = (ROOT / "cloud/supabase/functions/nomos-cloud-shadow/index.ts").read_text(encoding="utf-8")
        self.assertIn("LOCAL_ONLY_SOVEREIGN_MODE", edge_ts)
        self.assertIn("SOFT_CAP_RATIO = 0.80", edge_ts)
        self.assertIn("await req.text()", edge_ts)
        self.assertIn("BigInt(", edge_ts)
        self.assertLess(edge_ts.index("hmacSha256Hex(clusterSecret, nodeHash)"), edge_ts.index("SOFT_CAP_RATIO) {"))

        gov = TokenBucketRateGovernor(capacity=5.0, refill_per_sec=1.0)
        w1 = gov.record_http_429_or_503(1792567600.0, attempt=1, retry_after_header="Wed, 21 Oct 2026 07:28:00 GMT")
        self.assertGreaterEqual(w1, 0.0)
        gov.circuit_open_until_sec = 2000.0
        gov.record_http_429_or_503(1900.0, attempt=1, retry_after_header="5")
        self.assertEqual(gov.circuit_open_until_sec, 2000.0)

        ing = VendorComplianceAPIIngestor(TokenBucketRateGovernor(capacity=5.0, refill_per_sec=1.0))
        res_null_ui = ing.ingest_batch(
            endpoint_url="https://api.openai.com/v1/compliance",
            raw_events=[{"id": "ev_null", "userIdentity": None}],
            now_sec=10.0,
        )
        self.assertEqual(res_null_ui["records"][0]["actor"], "vendor:actor")
        with self.assertRaises(ValueError):
            ing.ingest_batch(
                endpoint_url="https://api.openai.com/v1/compliance",
                raw_events=[{"id": str(i)} for i in range(1001)],
                now_sec=11.0,
            )

        relay = ZeroKnowledgeBlindRelay()
        reg = relay.register_session("tomb_guarded_01", now=100.0, require_write_token=True)
        wtok = reg["write_token"]
        aead_k = b"z" * 32
        att = {"session_id": "tomb_guarded_01", "workspace_tree_sha256": "c" * 64, "allowed": True, "readiness_score_pct": 100.0}
        env1 = seal_zk_attestation_envelope({**att, "seq_no": 1}, aead_k, "tomb_guarded_01", seq_no=1)
        relay.push_encrypted_envelope(env1, now=101.0, write_token=wtok)
        self.assertIsNone(relay.poll_encrypted_envelope("tomb_guarded_01", now=800.0))
        with self.assertRaisesRegex(ValueError, "SESSION_WRITE_TOKEN_MISMATCH"):
            relay.register_session("tomb_guarded_01", now=801.0)
        env2 = seal_zk_attestation_envelope({**att, "seq_no": 2}, aead_k, "tomb_guarded_01", seq_no=2)
        with self.assertRaisesRegex(ValueError, "SESSION_WRITE_TOKEN_MISMATCH"):
            relay.push_encrypted_envelope(env2, now=802.0)
        relay.push_encrypted_envelope(env2, now=802.0, write_token=wtok)
        env_jump = seal_zk_attestation_envelope({**att, "seq_no": 5000}, aead_k, "tomb_guarded_01", seq_no=5000)
        with self.assertRaisesRegex(ValueError, "SEQ_NO_JUMP_EXCEEDED"):
            relay.push_encrypted_envelope(env_jump, now=803.0, write_token=wtok)

        umask_probe = subprocess.run(
            [
                sys.executable,
                "-I",
                "-c",
                (
                    "import os, sys; sys.path.insert(0, os.getcwd()); "
                    "import engine, bootstrap.fs_atomic_writer; "
                    "m = 0o200 if os.name == 'nt' else 0o022; os.umask(m); "
                    "import cloud.zk_crypto, cloud.zk_local_bridge; "
                    "assert os.umask(m) == m"
                ),
            ],
            cwd=str(ROOT),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(umask_probe.returncode, 0, umask_probe.stderr)

        p_out = io.StringIO()
        with redirect_stdout(p_out):
            self.assertEqual(cli_run_zk_bridge(["pair", "--session-id", "enc_ks_01", "--workspace", str(self.ws)]), 0)
        ks_file = self.ws / ".nomos42_data" / "anchors" / "zk_pair_enc_ks_01.json"
        ks_text = ks_file.read_text(encoding="utf-8")
        self.assertNotIn("PRIVATE KEY", ks_text)
        self.assertIn("encrypted_private_key", ks_text)
        self.assertTrue((self.ws / ".nomos42_data" / "anchors" / "fim_secret.key").is_file())
        recovered_pem = load_paired_private_key_pem(self.ws, "enc_ks_01")
        self.assertIn("PRIVATE KEY", recovered_pem)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli_run_zk_bridge(["shred", "--session-id", "enc_ks_01", "--workspace", str(self.ws)]), 0)
        self.assertFalse(ks_file.exists())

        adapters = DualModeAdapterRegistry(self.ws)
        for st in adapters.list_adapters_status():
            self.assertEqual(st["active_mode"], "MODE_B_PURE_STDLIB")
        pii_res = adapters.scrub_pii(f"Contact jane@acme.org card {_make_valid_luhn('453914', 16)}")
        self.assertNotIn("jane@acme.org", pii_res["redacted_text"])
        self.assertIn("[REDACTED_PAYMENT_CARD]", pii_res["redacted_text"])

        self.assertFalse(adapters.verify_media_provenance_bytes(b"jumb fake c2pa.assertions")["has_c2pa_jumbf"])
        large_box = b"\x00\x00\x00\x01jumb" + (28).to_bytes(8, "big") + b"c2pa_manifest"[:12]
        self.assertTrue(adapters.verify_media_provenance_bytes(large_box)["iso_bmff_box_verified"])

        bad_span_hdr = b'{"w":{"dtype":"F32","shape":[2,2],"data_offsets":[0,8]}}'
        bad_span_st = len(bad_span_hdr).to_bytes(8, "little") + bad_span_hdr + (b"\x00" * 8)
        self.assertFalse(adapters.validate_model_artifact(bad_span_st)["safetensors_header_valid"])

        cf = adapters.solve_minimum_l1_counterfactual({"x": 0.0}, {"x": 3.0}, 1.0)
        self.assertGreaterEqual(cf["counterfactual_features"]["x"] * 3.0, 1.0)
        self.assertEqual(LiveGladiatorialArenaRunner(self.ws).run_live_gladiatorial_benchmarks()["f1_score"], 1.0)


if __name__ == "__main__":
    unittest.main()
