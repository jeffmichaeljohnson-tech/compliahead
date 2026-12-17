#!/opt/homebrew/bin/python3 -I
"""
Behavioral Verification Suite for Phase 9 — Architectural Modularization & Hardening:
1. Repository-wide `<= 380` LOC ceiling across 100% of non-test Python modules + `0` AST anti-stub violations
2. Shared PII, Luhn-16, Shannon entropy & secret scanning primitives (`shields/redaction_primitives.py`)
3. Unified Loopback HTTP Security Middleware (`apps/verification/loopback_http_guard.py`)
4. `@dataclass(frozen=True)` typed verdict contracts (`FrozenInstanceError` + `.to_dict()` parity)
5. Streaming `hashlib.file_digest` tree SHA-256 & multi-instance stat-cached `GuardianKeyStore`
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.verification.biometric_quorum_engine import (
    QuorumVerificationContract,
    verify_multimodal_human_quorum_typed,
)
from apps.verification.loopback_http_guard import LoopbackGuardVerdict, LoopbackHttpSecurityGuard
from apps.verification.webauthn_crypto import (
    GuardianKeyStore,
    WebAuthnAssertionContract,
    cose_p256_to_spki_pem,
    verify_webauthn_es256_assertion_typed,
)
from bootstrap.publish_gate import (
    PublishReadinessContract,
    compute_project_tree_sha256,
    evaluate_project_publish_readiness,
    evaluate_project_publish_readiness_typed,
)
from readiness.verifier import MAX_NON_TEST_MODULE_LOC, ast_anti_stub_violations
from shields.brand_clearance import TrademarkClearanceContract, evaluate_brand_trademark_clearance_typed
from shields.pipeline_shields import ShieldSuiteContract, run_solopreneur_shields_typed
from shields.redaction_primitives import (
    SECRET_SCAN_REGEXES,
    compute_shannon_entropy,
    is_high_entropy_secret,
    luhn_valid_16,
    scrub_pii_string,
)

SKIP_SCAN_PARTS = {".git", ".nomos42_data", "__pycache__", "tests", "node_modules", ".venv"}


class TestPhase9RefactorAndContracts(unittest.TestCase):
    def test_01_all_non_test_python_modules_strictly_within_380_loc_and_zero_stubs(self) -> None:
        checked = 0
        oversized: list[str] = []
        stubs: list[str] = []
        for dirpath, dirnames, filenames in os.walk(ROOT):
            dirnames[:] = [d for d in dirnames if d not in SKIP_SCAN_PARTS and not d.startswith(".claude")]
            rel_dir = Path(dirpath).relative_to(ROOT)
            if any(part in SKIP_SCAN_PARTS for part in rel_dir.parts):
                continue
            for fn in filenames:
                if not fn.endswith(".py"):
                    continue
                fp = Path(dirpath) / fn
                rel_s = fp.relative_to(ROOT).as_posix()
                checked += 1
                loc = len(fp.read_text(encoding="utf-8").splitlines())
                if loc > MAX_NON_TEST_MODULE_LOC:
                    oversized.append(f"{rel_s}:{loc}")
                for v in ast_anti_stub_violations(fp):
                    stubs.append(f"{rel_s}:{v}")
        self.assertGreaterEqual(checked, 45)
        self.assertEqual(oversized, [], f"Modules exceeding {MAX_NON_TEST_MODULE_LOC} LOC: {oversized}")
        self.assertEqual(stubs, [], f"AST stub violations found: {stubs}")

    def test_02_shared_redaction_primitives_luhn16_entropy_and_pii_scrubber(self) -> None:
        valid_card = "4539" + "-1488-" + "0343-" + "6467"
        invalid_card = "4539" + "-1488-" + "0343-" + "6468"
        self.assertTrue(luhn_valid_16(valid_card))
        self.assertFalse(luhn_valid_16(invalid_card))

        ssn_sample = "123" + "-45-" + "6789"
        scrubbed, hit = scrub_pii_string(f"Tax {ssn_sample} Card {valid_card} Ref {invalid_card}")
        self.assertEqual(hit, 1)
        self.assertIn("[REDACTED_SSN]", scrubbed)
        self.assertIn("[REDACTED_PAYMENT_CARD]", scrubbed)
        self.assertIn(invalid_card, scrubbed)

        high_ent = "aB9_xK2+mQ7-pL4=zR8wY3nJ6vC1"
        self.assertGreaterEqual(compute_shannon_entropy(high_ent), 3.85)
        self.assertTrue(is_high_entropy_secret(high_ent))
        self.assertFalse(is_high_entropy_secret("aaaaabbbbbcccccdddddeeeee"))
        self.assertGreaterEqual(len(SECRET_SCAN_REGEXES), 4)

    def test_03_unified_loopback_http_security_guard_blocks_rebinding_bounds_csrf_bearer(self) -> None:
        rebinding = LoopbackHttpSecurityGuard.validate_request("GET", {"Host": "evil.attacker.tld:8420"})
        self.assertEqual(rebinding.status_code, 403)
        self.assertIn("DNS_REBINDING_BLOCKED", rebinding.message)

        neg_cl = LoopbackHttpSecurityGuard.validate_request(
            "POST", {"Host": "127.0.0.1:8420", "Content-Length": "-5"}
        )
        self.assertEqual(neg_cl.status_code, 400)

        huge_cl = LoopbackHttpSecurityGuard.validate_request(
            "POST", {"Host": "localhost:8420", "Content-Length": "9999999"}, max_body_bytes=1024
        )
        self.assertEqual(huge_cl.status_code, 413)

        bad_csrf = LoopbackHttpSecurityGuard.validate_request(
            "POST",
            {"Host": "[::1]:8420", "X-Nomos-CSRF": "wrong"},
            expected_csrf_token="secret-csrf-123",
        )
        self.assertEqual(bad_csrf.status_code, 403)

        bad_bearer = LoopbackHttpSecurityGuard.validate_request(
            "POST",
            {"Host": "127.0.0.1:8420", "X-Nomos-CSRF": "secret-csrf-123", "Authorization": "Bearer wrong"},
            expected_csrf_token="secret-csrf-123",
            expected_bearer_token="tok-abc",
        )
        self.assertEqual(bad_bearer.status_code, 401)

        ok_verdict = LoopbackHttpSecurityGuard.validate_request(
            "POST",
            {"Host": "127.0.0.1:8420", "X-Nomos-CSRF": "secret-csrf-123", "Authorization": "Bearer tok-abc"},
            b"{}",
            expected_csrf_token="secret-csrf-123",
            expected_bearer_token="tok-abc",
        )
        self.assertEqual(ok_verdict, LoopbackGuardVerdict(200, "OK"))
        hdrs = LoopbackHttpSecurityGuard.security_headers("default-src 'self'")
        self.assertEqual(hdrs["X-Content-Type-Options"], "nosniff")
        self.assertEqual(hdrs["X-Frame-Options"], "DENY")

    def test_04_frozen_typed_verdict_contracts_immutability_and_dict_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "README.md").write_text("# Sample App\n", encoding="utf-8")
            typed_pub = evaluate_project_publish_readiness_typed(ws, "git status")
            dict_pub = evaluate_project_publish_readiness(ws, "git status")
            self.assertIsInstance(typed_pub, PublishReadinessContract)
            self.assertEqual(typed_pub.to_dict(), dict_pub)
            with self.assertRaises(FrozenInstanceError):
                typed_pub.allowed = False  # type: ignore[misc]

            tm_contract = evaluate_brand_trademark_clearance_typed(
                {"package.json": '{"name": "UniqueSovereignMintBrand"}'}
            )
            self.assertIsInstance(tm_contract, TrademarkClearanceContract)
            self.assertTrue(tm_contract.cleared)
            with self.assertRaises(FrozenInstanceError):
                tm_contract.cleared = False  # type: ignore[misc]

        shield_contract = run_solopreneur_shields_typed({"voice_config": {"recordingEnabled": False}})
        self.assertIsInstance(shield_contract, ShieldSuiteContract)
        self.assertIn("allowed", shield_contract.to_dict())
        with self.assertRaises(FrozenInstanceError):
            shield_contract.allowed = False  # type: ignore[misc]

        wa_contract = verify_webauthn_es256_assertion_typed(
            assertion={"credential_id": "missing"},
            expected_challenge_b64url="chal",
            expected_rp_id="127.0.0.1",
            expected_origin="http://127.0.0.1:8420",
            guardian_store=GuardianKeyStore(),
        )
        self.assertIsInstance(wa_contract, WebAuthnAssertionContract)
        self.assertFalse(wa_contract.verified)
        with self.assertRaises(FrozenInstanceError):
            wa_contract.verified = True  # type: ignore[misc]

        quorum_contract = verify_multimodal_human_quorum_typed(
            submission={"human_dwell_ms": 200.0},
            challenge={"challenge_b64url": "w1", "min_dwell_ms": 1500.0},
            expected_rp_id="127.0.0.1",
            expected_origin="http://127.0.0.1:8420",
            guardian_store=GuardianKeyStore(),
        )
        self.assertIsInstance(quorum_contract, QuorumVerificationContract)
        self.assertFalse(quorum_contract.quorum_verified)
        with self.assertRaises(FrozenInstanceError):
            quorum_contract.quorum_verified = True  # type: ignore[misc]

    def test_05_streaming_tree_digest_and_stat_cached_guardian_keystore_auto_reload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            big_bin = ws / "payload.bin"
            big_bin.write_bytes(os.urandom(150_000))  # > 2x 64 KiB chunks
            d1 = compute_project_tree_sha256(ws)
            d2 = compute_project_tree_sha256(ws)
            self.assertEqual(len(d1), 64)
            self.assertEqual(d1, d2)
            big_bin.write_bytes(os.urandom(150_000))
            self.assertNotEqual(d1, compute_project_tree_sha256(ws))

            store_file = ws / "guardians.json"
            store_a = GuardianKeyStore(store_file)
            store_b = GuardianKeyStore(store_file)
            pem = cose_p256_to_spki_pem({1: 2, 3: -7, -1: 1, -2: b"\x11" * 32, -3: b"\x22" * 32})
            store_a.enroll_guardian("cred-stat-reload", pem, initial_sign_count=7)
            reloaded = store_b.get_guardian("cred-stat-reload")
            self.assertIsNotNone(reloaded)
            assert reloaded is not None
            self.assertEqual(reloaded["sign_count"], 7)


if __name__ == "__main__":
    unittest.main()
