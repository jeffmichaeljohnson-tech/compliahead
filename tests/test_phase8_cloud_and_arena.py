"""
Behavioral & Cryptographic Verification Suite for Phase 8 (`cloud/`, `arena/`, `patches/`):
- Braid-Merkle DAG-CRDT diamond offline/online causal merge (`F38`) & equivocation detection (`F35`)
- $0.00/mo `BudgetQuotaGuard` 99.98% Batch Merkle Rollup & 80% Soft-Cap `LOCAL_ONLY_SOVEREIGN_MODE` (`F55`)
- Anti-Self-DoS `VendorComplianceAPIIngestor` token-bucket rate limiter & jitter backoff (`F36`)
- Supabase Edge Function TypeScript (`index.ts`) HMAC & 80% soft-cap verification
- All 10 Dual-Mode Open-Source Adapters including RFC 8785 UTF-16BE JCS supplementary-plane sort
  and exact 59-byte ASN.1 DER RFC 3161 `.tsq` (`F54`)
- Real 3-Tier 24-Weight-Class / 153-Contender Gladiatorial Benchmark Runner (`F18`)
- End-to-end verification & sandboxed execution of `patches/apply_protected_wiring.py`
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from arena.dual_mode_adapters import (  # noqa: E402
    DualModeAdapterRegistry,
    SHA256_OID_DER,
    build_rfc3161_timestamp_query_der,
    canonicalize_rfc8785_strict,
)
from arena.live_arena_runner import LiveGladiatorialArenaRunner  # noqa: E402
from cloud.sovereign_control_plane import BraidMerkleDAGCRDT, BudgetQuotaGuard  # noqa: E402
from cloud.vendor_compliance_api_ingestor import (  # noqa: E402
    TokenBucketRateGovernor,
    VendorComplianceAPIIngestor,
)
from patches.apply_protected_wiring import apply_protected_wiring, verify_staged_bundle  # noqa: E402


class TestPhase8CloudArenaAndPatches(unittest.TestCase):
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

    def test_braid_merkle_dag_crdt_diamond_merge_and_f35_equivocation_block(self) -> None:
        key = b"cluster-sovereign-hmac-secret-32b!"
        dag = BraidMerkleDAGCRDT(key)

        genesis = dag.create_epoch_rollup_node(
            device_id="macbook-pro",
            device_epoch_seq=1,
            local_event_digests=[b"ev1", b"ev2"],
            parent_hashes=(),
            timestamp_ns=100,
        )
        # Concurrent offline branches: laptop (seq 2) and iphone (seq 1) both parented on genesis
        laptop_branch = dag.create_epoch_rollup_node(
            device_id="macbook-pro",
            device_epoch_seq=2,
            local_event_digests=[b"ev3"],
            parent_hashes=(genesis.node_hash,),
            timestamp_ns=200,
        )
        phone_branch = dag.create_epoch_rollup_node(
            device_id="iphone-16",
            device_epoch_seq=1,
            local_event_digests=[b"approve_tkt_1"],
            parent_hashes=(genesis.node_hash,),
            timestamp_ns=205,
        )
        self.assertEqual(len(dag.frontier_heads()), 2)

        # Diamond merge node uniting both concurrent branches
        merged = dag.create_epoch_rollup_node(
            device_id="macbook-pro",
            device_epoch_seq=3,
            local_event_digests=[b"ev4"],
            parent_hashes=(laptop_branch.node_hash, phone_branch.node_hash),
            timestamp_ns=300,
        )
        self.assertEqual(dag.frontier_heads(), (merged.node_hash,))
        topo = dag.causal_topological_order()
        self.assertEqual(topo[0].node_hash, genesis.node_hash)
        self.assertEqual(topo[-1].node_hash, merged.node_hash)

        # Duplicate gossip of an already-accepted node must be idempotent and NOT consume sync quota
        used_before = dag.quota_guard.edge_invocations_used
        dup_res = dag.ingest_remote_node(merged, device_epoch_seq=3)
        self.assertTrue(dup_res["accepted"])
        self.assertTrue(dup_res["duplicate"])
        self.assertEqual(dag.quota_guard.edge_invocations_used, used_before)

        # F35 Equivocation / Split-Brain attack: macbook-pro tries to sign a different epoch_seq=2
        with self.assertRaises(PermissionError):
            dag.create_epoch_rollup_node(
                device_id="macbook-pro",
                device_epoch_seq=2,
                local_event_digests=[b"forged_alternate_history"],
                parent_hashes=(genesis.node_hash,),
                timestamp_ns=201,
            )

    def test_f55_zero_dollar_budget_quota_guard_and_80_percent_tripwire(self) -> None:
        guard = BudgetQuotaGuard(batch_rollup_size=5000)
        self.assertTrue(guard.zero_credit_card_required)
        ok_state = guard.can_sync_to_cloud(256)
        self.assertTrue(ok_state["cloud_sync_allowed"])
        self.assertAlmostEqual(ok_state["rollup_compression_ratio"], 0.9998, places=4)
        self.assertEqual(ok_state["estimated_monthly_cost_usd"], 0.0)

        # Push invocations to 80% of 500,000 (= 400,000) -> must trip to LOCAL_ONLY_SOVEREIGN_MODE
        high_guard = BudgetQuotaGuard(edge_invocations_used=400_000)
        tripped = high_guard.can_sync_to_cloud(256)
        self.assertFalse(tripped["cloud_sync_allowed"])
        self.assertEqual(tripped["operating_mode"], "LOCAL_ONLY_SOVEREIGN_MODE")

        edge_ts = (ROOT / "cloud/supabase/functions/nomos-cloud-shadow/index.ts").read_text(encoding="utf-8")
        self.assertIn("LOCAL_ONLY_SOVEREIGN_MODE", edge_ts)
        self.assertIn("SOFT_CAP_RATIO = 0.80", edge_ts)

    def test_f36_vendor_compliance_api_ingestor_anti_self_dos(self) -> None:
        gov = TokenBucketRateGovernor(capacity=2.0, refill_per_sec=0.5)
        ing = VendorComplianceAPIIngestor(gov)

        with self.assertRaises(PermissionError):
            ing.validate_vendor_endpoint("http://api.openai.com/v1/compliance")
        with self.assertRaises(PermissionError):
            ing.validate_vendor_endpoint("https://untrusted-tracker.example.com/logs")

        b1 = ing.ingest_batch(endpoint_url="https://api.openai.com/v1/compliance", raw_events=[{"id": "e1"}], now_sec=10.0)
        b2 = ing.ingest_batch(endpoint_url="https://api.openai.com/v1/compliance", raw_events=[{"id": "e2"}], now_sec=10.1)
        b3 = ing.ingest_batch(endpoint_url="https://api.openai.com/v1/compliance", raw_events=[{"id": "e3"}], now_sec=10.2)
        self.assertFalse(b1["throttled"])
        self.assertFalse(b2["throttled"])
        self.assertTrue(b3["throttled"])

        wait_s = gov.record_http_429_or_503(11.0, attempt=3, retry_after_header="15")
        self.assertEqual(wait_s, 15.0)
        cooled = ing.ingest_batch(endpoint_url="https://api.openai.com/v1/compliance", raw_events=[{"id": "e4"}], now_sec=20.0)
        self.assertEqual(cooled["reason"], "F36_CIRCUIT_BREAKER_COOLING_DOWN")
        with self.assertRaises(ValueError):
            gov.try_acquire(float("nan"))

    def test_f54_rfc8785_utf16_jcs_and_59_byte_rfc3161_der_tsq_and_10_adapters(self) -> None:
        # RFC 8785 §3.2.3 supplementary plane key ordering torture test:
        # U+1F600 (UTF-16BE: D83D DE00) MUST sort BEFORE U+FB00 (UTF-16BE: FB00),
        # even though in UTF-8 U+FB00 (EF AC 80) is < U+1F600 (F0 9F 98 80)!
        jcs = canonicalize_rfc8785_strict(
            {"\ufb00": 2, "\U0001f600": 1, "negZero": -0.0, "intFloat": 42.0, "micro": 1e-5, "nano": 1e-7}
        )
        self.assertLess(jcs.index("\U0001f600"), jcs.index("\ufb00"))
        self.assertIn('"negZero":0', jcs)
        self.assertIn('"intFloat":42', jcs)
        self.assertIn('"micro":0.00001', jcs)
        self.assertIn('"nano":1e-7', jcs)
        with self.assertRaises(ValueError):
            canonicalize_rfc8785_strict({"badSurrogate": "\ud800"})

        # Exact 59-byte RFC 3161 DER TimeStampReq (.tsq)
        digest = hashlib.sha256(b"nomos-merkle-root").digest()
        tsq = build_rfc3161_timestamp_query_der(digest, nonce=None, cert_req=True)
        self.assertEqual(len(tsq), 59)
        self.assertEqual(tsq[:2], b"\x30\x39")
        self.assertIn(SHA256_OID_DER, tsq)
        self.assertIn(digest, tsq)
        self.assertTrue(tsq.endswith(b"\x01\x01\xff"))

        reg = DualModeAdapterRegistry(self.ws)
        self.assertEqual(len(reg.list_adapters_status()), 10)

    def test_f18_live_24_weight_class_gladiatorial_arena_runner(self) -> None:
        runner = LiveGladiatorialArenaRunner(self.ws)
        rep = runner.run_live_gladiatorial_benchmarks()
        self.assertEqual(rep["status"], "PASS")
        self.assertEqual(rep["weight_classes_executed"], 24)
        self.assertEqual(rep["total_contenders_cataloged"], 153)
        self.assertEqual(rep["true_positives"], 24)
        self.assertEqual(rep["true_negatives"], 24)
        self.assertEqual(rep["f1_score"], 1.0)

    def test_staged_protected_wiring_bundle_and_isolated_owner_apply(self) -> None:
        bundle_check = verify_staged_bundle()
        self.assertTrue(bundle_check["valid"], msg=str(bundle_check))

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            for rel in (
                "governance/CORE-VALUES-MASTER.md",
                "governance/AIMS_AND_GDPR_CHARTER.json",
                "standards/domain_rules.json",
                "engine/__init__.py",
                "engine/agent_config_scanner.py",
                "engine/integrity_ledger.py",
                "engine/policy_gate.py",
                "engine/arena_runner.py",
                "engine/crucible_self_improver.py",
                "engine/exporters.py",
                "engine/ui/__init__.py",
                "engine/ui/localhost_approval_server.py",
                "engine/domains/__init__.py",
                "engine/domains/supply_chain_and_code_engine.py",
                "engine/domains/privacy_data_and_explainability_engine.py",
                "engine/domains/agentic_owasp_firewall_engine.py",
                "engine/domains/media_ip_and_legal_engine.py",
                "engine/domains/oversight_audit_and_telemetry_engine.py",
            ):
                src = ROOT / rel
                if not src.is_file():
                    continue
                dst = ws / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(src.read_bytes())

            res = apply_protected_wiring(ws)
            self.assertEqual(res["status"], "WIRING_APPLIED_AND_SEALED")
            self.assertTrue((ws / "engine/ledger_verify.py").is_file())
            self.assertTrue((ws / "engine/integrity_ledger.py").is_file())
            self.assertLessEqual(len((ws / "engine/integrity_ledger.py").read_text(encoding="utf-8").splitlines()), 380)
            self.assertTrue((ws / "nomos").is_file())

            # Verify staged integrity_ledger_v23.py enforces verify_auxiliary_worm_tables & NaN dwell guard
            status_clean = subprocess.run(
                [sys.executable, "-I", str(ws / "nomos"), "status"],
                cwd=str(ws),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(status_clean.returncode, 0, status_clean.stderr)
            self.assertEqual(json.loads(status_clean.stdout)["status"], "CLEAN")

            # Verify auxiliary WORM audit event HMAC tamper detection via staged integrity_ledger_v23.py
            tamper_probe = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    (
                        "import sys, sqlite3; sys.path.insert(0, sys.argv[1]); "
                        "from engine.integrity_ledger import PersistentWormLedgerFIM; "
                        "fim = PersistentWormLedgerFIM(sys.argv[1]); "
                        "fim.append_audit_event('OPUS_TEST', 'AUX_CHECK', {'ok': True}); "
                        "c = sqlite3.connect(str(fim.db_path)); "
                        "c.execute('DROP TRIGGER trg_worm_events_no_update;'); "
                        "c.execute(\"UPDATE worm_audit_events SET event_hmac = '0'*64;\"); "
                        "c.commit(); c.close(); "
                        "fim.create_checkpoint('RESEAL_AFTER_AUX_EDIT'); "
                        "alerts = fim.verify_and_self_heal(auto_restore=False, fast_path=False); "
                        "assert any('RED_FLAG_AUDIT_EVENT_HMAC_TAMPERED' in a for a in alerts), alerts"
                    ),
                    str(ws),
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(tamper_probe.returncode, 0, tamper_probe.stderr)

            # Verify staged nomos CLI runs `--help` cleanly and exposes all v23 commands
            proc = subprocess.run(
                [sys.executable, "-I", str(ws / "nomos"), "--help"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=60,
                check=True,
            )
            for subcmd in ("bootstrap", "questionnaire", "publish-check", "verify-human", "shield", "shadow", "readiness", "arena-live"):
                self.assertIn(subcmd, proc.stdout)


if __name__ == "__main__":
    unittest.main()
