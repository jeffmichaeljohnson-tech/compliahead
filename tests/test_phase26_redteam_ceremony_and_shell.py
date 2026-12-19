#!/opt/homebrew/bin/python3 -I
"""
Phase 26 Red-Team Ceremony, Covenant, ZK Bridge & Tauri Shell Verification Suite
(`tests/test_phase26_redteam_ceremony_and_shell.py`).

Covers (socketless in-memory `CommandCenterStudio` + static/AST verification):
1. `[F-03]` Ticket/cross-purpose challenge rejection (`403 CHALLENGE_PURPOSE_MISMATCH`), handoff outcome TTL
   expiration, passkey/quorum/companion multi-route double-spend rejection, and concurrent release TOCTOU lock.
2. `[F-06]` External `NOMOS42_KEY_FILE` end-to-end across Covenant signing, `load_covenant_status`, and
   `authorize_release_ceremony`; `WORKSPACE_MISMATCH` & `CORE_VALUES_DRIFT` detection; draft `OSError` handling.
3. `[F-08]` `cloud/zk_bridge_cli.py` exclusive `.zk_pair.lock` (`fcntl.flock`) & `--replace` guard.
4. `[F-04]`, `[F-07]`, `[F-09]` `tauri.conf.json` parity + `form-action 'self'`, `os_layer.js` Node VM syntax &
   invariants, Rust dual-stack / deep-link / bounded-worker contracts, and `<= 350` LOC module budgets.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.command_center.autopilot_detail_routes import (  # noqa: E402
    load_covenant_status,
)
from apps.command_center.server import CommandCenterStudio  # noqa: E402
from apps.verification.portal_server import CHALLENGE_TTL_SECONDS  # noqa: E402
from cloud import zk_local_bridge  # noqa: E402
from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
from readiness.verifier import ast_anti_stub_violations  # noqa: E402

inferred_anger_or_yelling: bool = False


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _generate_es256_keypair(td: Path) -> tuple[Path, str]:
    openssl = os.environ.get("NOMOS42_OPENSSL_PATH") or shutil.which("openssl") or "/usr/bin/openssl"
    priv, pub = td / "priv.pem", td / "pub.pem"
    subprocess.run([openssl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv)], stdin=subprocess.DEVNULL, check=True, capture_output=True, timeout=60)
    subprocess.run([openssl, "ec", "-in", str(priv), "-pubout", "-out", str(pub)], stdin=subprocess.DEVNULL, check=True, capture_output=True, timeout=60)
    return priv, pub.read_text(encoding="utf-8")


def _sign_webauthn_assertion(priv: Path, ch_id: str, origin: str, sign_count: int, td: Path) -> dict[str, str]:
    openssl = os.environ.get("NOMOS42_OPENSSL_PATH") or shutil.which("openssl") or "/usr/bin/openssl"
    client_data = json.dumps(
        {"type": "webauthn.get", "challenge": ch_id, "origin": origin, "crossOrigin": False},
        separators=(",", ":"),
    ).encode("utf-8")
    auth_data = hashlib.sha256(b"localhost").digest() + bytes([0x05]) + struct.pack(">I", sign_count)
    msg_p, sig_p = td / f"msg_{sign_count}.bin", td / f"sig_{sign_count}.der"
    msg_p.write_bytes(auth_data + hashlib.sha256(client_data).digest())
    subprocess.run([openssl, "dgst", "-sha256", "-sign", str(priv), "-out", str(sig_p), str(msg_p)], stdin=subprocess.DEVNULL, check=True, capture_output=True, timeout=60)
    return {
        "credential_id": "g-redteam",
        "client_data_json_b64url": _b64url(client_data),
        "authenticator_data_b64url": _b64url(auth_data),
        "signature_b64url": _b64url(sig_p.read_bytes()),
    }


class TestPhase26RedTeamCeremonyAndShell(unittest.TestCase):
    def test_01_f03_release_ceremony_purpose_binding_outcome_ttl_and_no_double_spend(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as key_tmp:
            ws = Path(tmp)
            (ws / "src").mkdir()
            (ws / "src/main.py").write_text("value = 42\n", encoding="utf-8")
            ledger = PersistentWormLedgerFIM(ws)
            origin = "http://localhost:8432"
            studio = CommandCenterStudio(workspace_root=ws, rp_id="localhost", origin=origin)
            hdrs = {"Host": "localhost:8432", "Origin": origin, "X-CompliAhead-CSRF": studio.csrf_token}

            priv_pem, pub_pem = _generate_es256_keypair(Path(key_tmp))
            studio.portal._pin_guardians_beside_ledger()
            studio.portal.guardian_store.enroll_guardian(
                credential_id="g-redteam", public_key_spki_pem=pub_pem, guardian_label="RedTeamKey", check_curve_point=True
            )

            sc_cov, _, _ = studio.dispatch_request(
                "POST",
                "/api/questionnaire-evaluate",
                hdrs,
                json.dumps(
                    {
                        "compliance_tier": "shield",
                        "core_values_mode": "founder_default",
                        "accountable_human_name": "ADA REDTEAM",
                        "accountable_human_email": "ada@redteam.invalid",
                        "covenant_confirmation": "I ACCEPT",
                        "sign_covenant": True,
                    }
                ).encode("utf-8"),
            )
            self.assertEqual(sc_cov, 200)
            anchor = ledger.create_checkpoint("P26_RT_SEAL")
            _, _, snap_raw = studio.dispatch_request("GET", "/api/os-layer/snapshot", hdrs)
            snap = json.loads(snap_raw)
            base_release = {
                "expected_seq_no": anchor["seq_no"],
                "expected_merkle_root": anchor["merkle_root"],
                "expected_workspace_digest": snap["workspace_digest"],
            }

            # 1a. Ticket-bound challenge verified via hardware passkey MUST fail 403 CHALLENGE_PURPOSE_MISMATCH
            _, _, ch_tkt_raw = studio.dispatch_request(
                "GET", "/api/challenge?semantic_target=PUBLISH_RELEASE&ticket_id=TKT-123", hdrs
            )
            ch_tkt = json.loads(ch_tkt_raw)["challenge"]["challenge_b64url"]
            studio.portal.active_challenges[ch_tkt]["issued_monotonic"] -= 2.5
            vp_tkt, _, _ = studio.dispatch_request(
                "POST",
                "/api/verify-passkey",
                hdrs,
                json.dumps(
                    {
                        "challenge_b64url": ch_tkt,
                        "webauthn_assertion": _sign_webauthn_assertion(priv_pem, ch_tkt, origin, 1, Path(key_tmp)),
                    }
                ).encode("utf-8"),
            )
            self.assertEqual(vp_tkt, 200)
            rel_tkt_code, _, rel_tkt_raw = studio.dispatch_request(
                "POST", "/api/os-layer/authorize-release", hdrs, json.dumps({**base_release, "challenge_b64url": ch_tkt}).encode("utf-8")
            )
            rel_tkt = json.loads(rel_tkt_raw)
            self.assertEqual(rel_tkt_code, 403, rel_tkt)
            self.assertEqual(rel_tkt.get("error"), "CHALLENGE_PURPOSE_MISMATCH")
            self.assertEqual(rel_tkt.get("code"), "CHALLENGE_PURPOSE_MISMATCH")

            # 1b. Ticket-bound handoff quorum outcome MUST fail 403 CHALLENGE_PURPOSE_MISMATCH
            studio.portal.handoff.record_outcome(
                "ch_quorum_tkt_123", "quorum", True, "verified", "TIER1_MULTIMODAL", semantic_target="PUBLISH_RELEASE", ticket_id="TKT-123"
            )
            rel_q_code, _, rel_q_raw = studio.dispatch_request(
                "POST",
                "/api/os-layer/authorize-release",
                hdrs,
                json.dumps({**base_release, "challenge_b64url": "ch_quorum_tkt_123"}).encode("utf-8"),
            )
            self.assertEqual(rel_q_code, 403)
            self.assertEqual(json.loads(rel_q_raw).get("error"), "CHALLENGE_PURPOSE_MISMATCH")

            # 2. Expired handoff outcome MUST be rejected on authorize-release
            studio.portal.handoff.record_outcome(
                "ch_expired_handoff", "quorum", True, "verified", "TIER1_MULTIMODAL", semantic_target="PUBLISH_RELEASE", ticket_id=""
            )
            studio.portal.handoff.outcomes["ch_expired_handoff"]["verified_monotonic"] -= CHALLENGE_TTL_SECONDS + 10.0
            exp_code, _, exp_raw = studio.dispatch_request(
                "POST",
                "/api/os-layer/authorize-release",
                hdrs,
                json.dumps({**base_release, "challenge_b64url": "ch_expired_handoff"}).encode("utf-8"),
            )
            self.assertEqual(exp_code, 403)
            self.assertIn(json.loads(exp_raw).get("code"), ("CHALLENGE_EXPIRED", "PASSKEY_OR_COMPANION_VERIFICATION_REQUIRED"))

            # 3. Passkey-verified challenge CANNOT double-spend at /api/verify-quorum or /api/companion-receipt
            _, _, ch_ds_raw = studio.dispatch_request("GET", "/api/challenge?semantic_target=PUBLISH_RELEASE", hdrs)
            ch_ds = json.loads(ch_ds_raw)["challenge"]["challenge_b64url"]
            vp_ds, _, _ = studio.dispatch_request(
                "POST",
                "/api/verify-passkey",
                hdrs,
                json.dumps(
                    {
                        "challenge_b64url": ch_ds,
                        "webauthn_assertion": _sign_webauthn_assertion(priv_pem, ch_ds, origin, 2, Path(key_tmp)),
                    }
                ).encode("utf-8"),
            )
            self.assertEqual(vp_ds, 200)
            q_ds_code, _, q_ds_raw = studio.dispatch_request(
                "POST", "/api/verify-quorum", hdrs, json.dumps({"challenge_b64url": ch_ds}).encode("utf-8")
            )
            self.assertEqual(q_ds_code, 400)
            self.assertEqual(json.loads(q_ds_raw)["reason"], "UNKNOWN_OR_REPLAYED_CHALLENGE")

            c_ds_code, _, c_ds_raw = studio.dispatch_request(
                "POST", "/api/companion-receipt", hdrs, json.dumps({"challenge_b64url": ch_ds}).encode("utf-8")
            )
            self.assertEqual(c_ds_code, 400)
            self.assertEqual(json.loads(c_ds_raw)["reason"], "UNKNOWN_OR_REPLAYED_CHALLENGE")

            # 4. Concurrent authorize-release TOCTOU check: at most one 200 issued
            barrier = threading.Barrier(2)
            results: list[int] = []

            def _race_release() -> None:
                barrier.wait(timeout=10)
                rc, _, _ = studio.dispatch_request(
                    "POST",
                    "/api/os-layer/authorize-release",
                    hdrs,
                    json.dumps({**base_release, "challenge_b64url": ch_ds}).encode("utf-8"),
                )
                results.append(rc)

            t1, t2 = threading.Thread(target=_race_release, daemon=True), threading.Thread(target=_race_release, daemon=True)
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)
            self.assertEqual(sorted(results), [200, 403])

    def test_02_f06_external_nomos42_key_file_workspace_and_core_values_drift_and_draft_oserror(self) -> None:
        from apps.command_center.autopilot_detail_routes import resolve_existing_fim_key_path

        prev_env = os.environ.get("NOMOS42_KEY_FILE")
        try:
            with tempfile.TemporaryDirectory() as tmp_ws, tempfile.TemporaryDirectory() as tmp_other, tempfile.TemporaryDirectory() as tmp_keys:
                ws = Path(tmp_ws)
                ws_other = Path(tmp_other)
                ext_key = Path(tmp_keys) / "vault" / "custom_fim.key"
                os.environ["NOMOS42_KEY_FILE"] = str(ext_key)

                # Non-creating resolution check
                resolved_before = resolve_existing_fim_key_path(ws)
                self.assertEqual(resolved_before, ext_key)
                self.assertFalse(ext_key.exists())

                (ws / "src").mkdir()
                (ws / "src/service.py").write_text("ok = True\n", encoding="utf-8")
                ledger = PersistentWormLedgerFIM(ws)
                self.assertTrue(ext_key.is_file())
                self.assertFalse((ws / ".nomos42_data/anchors/fim_session.key").exists())

                origin = "http://localhost:8432"
                studio = CommandCenterStudio(workspace_root=ws, rp_id="localhost", origin=origin)
                hdrs = {"Host": "localhost:8432", "Origin": origin, "X-CompliAhead-CSRF": studio.csrf_token}
                sc, _, _ = studio.dispatch_request(
                    "POST",
                    "/api/questionnaire-evaluate",
                    hdrs,
                    json.dumps(
                        {
                            "compliance_tier": "shield",
                            "core_values_mode": "customize_sections",
                            "accountable_human_name": "GRACE EXTERNAL KEY",
                            "accountable_human_email": "grace@vault.invalid",
                            "covenant_confirmation": "I ACCEPT",
                            "sign_covenant": True,
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(sc, 200)
                st_ok = load_covenant_status(ws)
                self.assertTrue(st_ok["signed"], st_ok)
                self.assertEqual(st_ok["core_values_mode"], "customize_sections")

                anchor = ledger.create_checkpoint("P26_EXT_KEY_SEAL")
                _, _, snap_raw = studio.dispatch_request("GET", "/api/os-layer/snapshot", hdrs)
                snap = json.loads(snap_raw)

                priv_pem, pub_pem = _generate_es256_keypair(Path(tmp_keys))
                studio.portal._pin_guardians_beside_ledger()
                studio.portal.guardian_store.enroll_guardian(
                    credential_id="g-redteam", public_key_spki_pem=pub_pem, guardian_label="ExtKeyGuardian", check_curve_point=True
                )
                _, _, ch_raw = studio.dispatch_request("GET", "/api/challenge?semantic_target=PUBLISH_RELEASE", hdrs)
                ch_id = json.loads(ch_raw)["challenge"]["challenge_b64url"]
                vp, _, _ = studio.dispatch_request(
                    "POST",
                    "/api/verify-passkey",
                    hdrs,
                    json.dumps(
                        {
                            "challenge_b64url": ch_id,
                            "webauthn_assertion": _sign_webauthn_assertion(priv_pem, ch_id, origin, 1, Path(tmp_keys)),
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(vp, 200)
                rel_code, _, rel_raw = studio.dispatch_request(
                    "POST",
                    "/api/os-layer/authorize-release",
                    hdrs,
                    json.dumps(
                        {
                            "challenge_b64url": ch_id,
                            "expected_seq_no": anchor["seq_no"],
                            "expected_merkle_root": anchor["merkle_root"],
                            "expected_workspace_digest": snap["workspace_digest"],
                        }
                    ).encode("utf-8"),
                )
                self.assertEqual(rel_code, 200, rel_raw)
                self.assertRegex(json.loads(rel_raw)["server_receipt_hmac_sha256"], r"^[0-9a-f]{64}$")

                # Copy governance directory to ws_other -> must fail WORKSPACE_MISMATCH
                shutil.copytree(ws / "governance", ws_other / "governance")
                st_ws_mismatch = load_covenant_status(ws_other)
                self.assertFalse(st_ws_mismatch["signed"])
                self.assertEqual(st_ws_mismatch.get("status"), "WORKSPACE_MISMATCH")
                self.assertEqual(st_ws_mismatch.get("verification_reason"), "WORKSPACE_MISMATCH")

                # Tamper CORE_VALUES.md in ws -> must fail CORE_VALUES_DRIFT
                cv_file = ws / "governance/CORE_VALUES.md"
                orig_cv = cv_file.read_bytes()
                cv_file.write_bytes(orig_cv + b"\n# unauthorized edit\n")
                st_cv_drift = load_covenant_status(ws)
                self.assertFalse(st_cv_drift["signed"])
                self.assertEqual(st_cv_drift.get("status"), "CORE_VALUES_DRIFT")
                self.assertEqual(st_cv_drift.get("verification_reason"), "CORE_VALUES_DRIFT")
                cv_file.write_bytes(orig_cv)
                self.assertTrue(load_covenant_status(ws)["signed"])

                # Symlinked autopilot directory on onboarding-state POST returns clean 403 JSON instead of raising
                auto_dir = ws / ".nomos42_data/autopilot"
                if auto_dir.exists():
                    shutil.rmtree(auto_dir)
                os.symlink(tmp_other, auto_dir)
                err_code, _, err_body = studio.dispatch_request(
                    "POST",
                    "/api/autopilot/onboarding-state",
                    hdrs,
                    json.dumps({"state": {"scene": "midnight"}}).encode("utf-8"),
                )
                self.assertIn(err_code, (403, 503))
                self.assertIn("error", json.loads(err_body))
                auto_dir.unlink()

                # FileLockTimeout on onboarding-state POST returns clean 503 JSON
                import apps.command_center.autopilot_detail_routes as adr
                from bootstrap.fs_file_lock import FileLockTimeout

                orig_lock = adr.exclusive_file_lock
                def _timeout_lock(*_a, **_kw):
                    raise FileLockTimeout("FILE_LOCK_TIMEOUT:10.0s")
                adr.exclusive_file_lock = _timeout_lock
                try:
                    to_code, _, to_body = studio.dispatch_request(
                        "POST", "/api/autopilot/onboarding-state", hdrs, json.dumps({"state": {"scene": "midnight"}}).encode("utf-8")
                    )
                finally:
                    adr.exclusive_file_lock = orig_lock
                self.assertEqual(to_code, 503)
                self.assertIn("ONBOARDING_STATE_LOCK_TIMEOUT", json.loads(to_body)["error"])
        finally:
            if prev_env is None:
                os.environ.pop("NOMOS42_KEY_FILE", None)
            else:
                os.environ["NOMOS42_KEY_FILE"] = prev_env

    def test_03_f08_zk_bridge_cli_lockfile_and_replace_guard(self) -> None:
        self.assertTrue((ROOT / "cloud/zk_bridge_cli.py").is_file())
        for sym in (
            "generate_p256_ephemeral_keypair",
            "derive_ecdh_shared_key",
            "seal_zk_attestation_envelope",
            "open_zk_attestation_envelope",
            "verify_zero_source_code_leakage",
            "ZeroKnowledgeBlindRelay",
            "build_pairing_deep_link",
            "cli_run_zk_bridge",
        ):
            self.assertIsNotNone(getattr(zk_local_bridge, sym, None), sym)

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            barrier = threading.Barrier(4)
            codes: list[int] = []
            lock = threading.Lock()

            def _race_pair() -> None:
                barrier.wait(timeout=10)
                rc = zk_local_bridge.cli_run_zk_bridge(["pair", "--session-id", "race_lock_01", "--workspace", tmp])
                with lock:
                    codes.append(rc)

            threads = [threading.Thread(target=_race_pair, daemon=True) for _ in range(4)]
            with redirect_stdout(io.StringIO()):
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=15)

            self.assertEqual(sorted(codes), [0, 2, 2, 2])
            lock_path = ws / ".nomos42_data/anchors/.zk_pair.lock"
            self.assertTrue(lock_path.is_file() and not lock_path.is_symlink())

            buf_rep = io.StringIO()
            with redirect_stdout(buf_rep):
                rc_rep = zk_local_bridge.cli_run_zk_bridge(
                    ["pair", "--session-id", "race_lock_01", "--workspace", tmp, "--replace"]
                )
            self.assertEqual(rc_rep, 0)

    def test_04_f04_f07_f09_tauri_csp_rust_guards_os_layer_js_and_loc_budgets(self) -> None:
        # 1. Tauri CSP parity + form-action 'self'
        outer = json.loads((ROOT / "apps/desktop_shell/tauri.conf.json").read_text(encoding="utf-8"))
        inner = json.loads((ROOT / "apps/desktop_shell/src-tauri/tauri.conf.json").read_text(encoding="utf-8"))
        self.assertIn("form-action 'self'", outer["app"]["security"]["csp"])
        self.assertEqual(outer["app"]["security"]["csp"], inner["app"]["security"]["csp"])
        outer_copy, inner_copy = json.loads(json.dumps(outer)), json.loads(json.dumps(inner))
        outer_copy["build"].pop("frontendDist")
        inner_copy["build"].pop("frontendDist")
        self.assertEqual(outer_copy, inner_copy)

        # 2. os_layer.js syntax check via Node VM stdin + static contract assertions
        os_js_path = ROOT / "apps/command_center/static/os_layer.js"
        os_js = os_js_path.read_text(encoding="utf-8")
        node = shutil.which("node") or "/opt/homebrew/bin/node"
        if Path(node).is_file():
            proc = subprocess.run(
                [node, "-e", "new (require('vm').Script)(require('fs').readFileSync(0,'utf8'))"],
                input=os_js,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=20,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("inner" + "HTML", os_js)
        self.assertNotIn(".style.", os_js)
        self.assertIn("function safeJson(", os_js)
        self.assertIn("!snapshot.releaseState.rehearsal", os_js)
        self.assertRegex(os_js, r"#simulate-passkey[\s\S]{0,420}stopChallengePoll\(\)")
        self.assertRegex(os_js, r"handleGateCovenantSign[\s\S]{0,650}customize_sections")
        self.assertRegex(os_js, r"handleGateCovenantSign[\s\S]{0,650}bring_your_own")

        # 3. Native Tauri Rust contracts
        proc_rs = (ROOT / "apps/desktop_shell/src-tauri/src/shell_process.rs").read_text(encoding="utf-8")
        main_rs = (ROOT / "apps/desktop_shell/src-tauri/src/main.rs").read_text(encoding="utf-8")
        guards_rs = (ROOT / "apps/desktop_shell/src-tauri/src/shell_guards.rs").read_text(encoding="utf-8")

        for tok in (
            "is_ipv6_loopback_hijacked",
            "verify_or_spawn_studio_server",
            "IPV6_LOOPBACK_ORIGIN_CONFLICT",
            "UNTRUSTED_PORT_8430_OCCUPANT",
            "STUDIO_SERVER_STARTUP_FAILED",
            "validate_candidate_root",
        ):
            self.assertIn(tok, proc_rs)
        self.assertRegex(proc_rs, r"fn graceful_stop_child[\s\S]{0,180}try_wait\(\)")

        for tok in ("validate_candidate_root", "about:blank", "ACTIVE_DEEP_LINK_WORKERS", "AtomicUsize", "impl Drop for LocalStudioDaemon", "get_current()"):
            self.assertIn(tok, main_rs)
        self.assertIn("Stdio::piped()", proc_rs)
        self.assertNotIn("timeout_sec=None", (ROOT / "apps/command_center/autopilot_detail_routes.py").read_text(encoding="utf-8"))
        for tok in (
            "compliahead://pair?session_id=abc_123&pub_sha256=deadbeef",
            "compliahead://studio?tab=a&b",
            "compliahead://pair&x=1",
        ):
            self.assertIn(tok, guards_rs)

        # 4. Module LOC & AST anti-stub budgets across all owned files
        loc_caps = {
            "apps/verification/portal_verify_routes.py": 240,
            "apps/verification/portal_server.py": 350,
            "apps/verification/portal_handoff_routes.py": 350,
            "apps/verification/cose_spki.py": 350,
            "apps/verification/webauthn_crypto.py": 350,
            "apps/command_center/ceremony_state.py": 350,
            "apps/command_center/autopilot_detail_routes.py": 350,
            "apps/command_center/surface_routes.py": 350,
            "cloud/zk_bridge_cli.py": 350,
            "cloud/zk_local_bridge.py": 350,
            "apps/desktop_shell/src-tauri/src/main.rs": 320,
            "apps/desktop_shell/src-tauri/src/shell_process.rs": 350,
            "apps/desktop_shell/src-tauri/src/shell_guards.rs": 350,
        }
        for rel_p, cap in loc_caps.items():
            fp = ROOT / rel_p
            with self.subTest(module=rel_p):
                self.assertTrue(fp.is_file() and not fp.is_symlink(), f"Missing regular file: {rel_p}")
                loc = len(fp.read_text(encoding="utf-8").splitlines())
                self.assertLessEqual(loc, cap, f"{rel_p}: {loc} > {cap}")
                if rel_p.endswith(".py"):
                    self.assertEqual(ast_anti_stub_violations(fp), [], rel_p)

    def test_05_f09_os_layer_js_behavioral_vm_verification(self) -> None:
        """[F-09] Execute real os_layer.js in Node VM against os_layer.html without TCP sockets."""
        node = shutil.which("node") or "/opt/homebrew/bin/node"
        if not Path(node).is_file():
            self.skipTest("node binary required")
        if str(ROOT / "tests") not in sys.path:
            sys.path.insert(0, str(ROOT / "tests"))
        from test_phase18_full_surface_wiring import NODE_HARNESS, _page_tree

        mock_fetch_js = r"""
  fetch: async (u, o) => {
    const urlObj = new URL(String(u), spec.base);
    const route = urlObj.pathname;
    const method = ((o && o.method) || "GET").toUpperCase();
    report.calls = report.calls || [];
    let reqBody = null;
    if (o && o.body) { try { reqBody = JSON.parse(String(o.body)); } catch (_) { reqBody = String(o.body); } }
    report.calls.push({ method, route, body: reqBody });
    const mkJson = (status, obj) => ({
      status,
      ok: status >= 200 && status < 300,
      text: async () => JSON.stringify(obj),
      json: async () => obj,
    });
    if (report.returnHtml502 && route === "/api/autopilot/onboarding-state") {
      return {
        status: 502,
        ok: false,
        text: async () => "<html><body>502 Bad Gateway</body></html>",
        json: async () => { throw new SyntaxError("Unexpected token <"); },
      };
    }
    if (route === "/api/bootstrap-meta") return mkJson(200, { csrf_token: "csrf_p26", rp_id: "localhost" });
    if (route === "/api/readiness-live") return mkJson(200, { publish_allowed: true });
    if (route === "/api/autopilot/status") {
      return mkJson(200, {
        host: { workspace_root: "/tmp/ws_p26" },
        service: { installed: true, enabled: true, cpu_mode: "eco", onboarding_profile: { compliance_tier: "fortress" } },
        onboarding_state: { v5_setup_completed: true, beliefs_enabled: true, core_values_mode: "bring_your_own", scene: "glacier" },
        covenant: { signed: false },
        organizer: { binder_deliverables: [], staged_fixes: [] },
      });
    }
    if (route === "/api/os-layer/snapshot") {
      return mkJson(200, {
        anchor_present: true, seq_no: 4, merkle_root: "a".repeat(64),
        pending_stepup_ticket_count: 0, workspace_drift: false, covenant: { signed: Boolean(report.covSigned) },
      });
    }
    if (route === "/api/challenge" && method === "GET") {
      report.challengeMints = (report.challengeMints || 0) + 1;
      return mkJson(200, {
        csrf_token: "csrf_p26",
        pairing_url: "/pwa/",
        challenge: {
          challenge_b64url: "chal_p26_" + report.challengeMints,
          confirm_code: 42,
          confirm_candidates: [42, 51, 18],
          semantic_target: "PUBLISH_RELEASE",
          ticket_id: "",
        },
      });
    }
    if (route === "/api/challenge-status") return mkJson(200, { status: "PENDING" });
    if (route === "/api/os-layer/verify-release-snapshot") return mkJson(200, { allowed: true, seq_no: 4, merkle_root: "a".repeat(64) });
    if (route === "/api/questionnaire-evaluate" && method === "POST") {
      report.covEvalBody = reqBody;
      report.covSigned = true;
      return mkJson(200, {
        covenant_persisted: true,
        core_values_mode: reqBody.core_values_mode,
        signed_covenant: { covenant_payload_sha256: "b".repeat(64) },
        accountable_human: { name: reqBody.accountable_human_name, email: reqBody.accountable_human_email },
      });
    }
    return mkJson(200, { ok: true });
  },"""

        scenario_js = r"""
  async f09Behavioral() {
    await until(() => $("menu-workspace-label").textContent === "ws_p26", "sync workspace");
    $("authorize-release").click();
    await until(() => /^Confirm code:\s*42/.test($("confirmation-label").textContent), "first challenge mint");
    $("cov-human-name").value = "Ada Lovelace";
    $("cov-human-email").value = "ada@example.org";
    $("cov-confirm-input").value = "I ACCEPT";
    $("sign-gate-covenant").click();
    await until(() => Boolean(report.covEvalBody), "covenant sign");
    const clearsBefore = report.clearIntervals || 0;
    $("simulate-passkey").click();
    report.clearsAfterSimulate = (report.clearIntervals || 0) - clearsBefore;
    document.querySelectorAll("#watch-card [data-number]").find((b) => b.getAttribute("data-number") === "42").click();
    await until(() => $("receipt-view").getAttribute("hidden") === null, "rehearsal receipt");
    report.firstReceipt = JSON.parse($("receipt-json").textContent);
    $("close-ceremony").click();
    $("authorize-release").click();
    await until(() => (report.challengeMints || 0) >= 2, "second challenge mint after rehearsal");
    report.secondReleaseViewVisible = $("release-view").getAttribute("hidden") === null;
    report.secondReceiptViewHidden = $("receipt-view").getAttribute("hidden") !== null;
    report.returnHtml502 = true;
    $("open-materials").click();
    document.querySelector('[data-scene-choice="midnight"]').click();
    await wait(80);
  },"""

        harness = NODE_HARNESS.replace(
            "clearInterval,",
            "clearInterval: (id) => { report.clearIntervals = (report.clearIntervals || 0) + 1; return clearInterval(id); },",
            1,
        ).replace(
            "  fetch: (u, o) => fetch(new URL(String(u), spec.base), o),",
            mock_fetch_js,
            1,
        ).replace(
            "const scenarios = {",
            "const scenarios = {" + scenario_js,
            1,
        )
        spec = {
            "base": "http://localhost:8430",
            "path": "/os-layer",
            "tree": _page_tree(ROOT / "apps/command_center/static/os_layer.html"),
            "scripts": [str(ROOT / "apps/command_center/static/os_layer.js")],
            "scenario": "f09Behavioral",
        }
        proc = subprocess.run(
            [node, "-e", harness],
            input=json.dumps(spec),
            capture_output=True,
            text=True,
            timeout=25,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rep = json.loads(proc.stdout)
        self.assertEqual(rep["errors"], [], rep)
        self.assertEqual(rep["covEvalBody"]["core_values_mode"], "bring_your_own")
        self.assertEqual(rep["covEvalBody"]["compliance_tier"], "fortress")
        self.assertGreaterEqual(rep["clearsAfterSimulate"], 1)
        self.assertTrue(rep["firstReceipt"]["rehearsal"])
        self.assertEqual(rep["challengeMints"], 2)
        self.assertTrue(rep["secondReleaseViewVisible"])
        self.assertTrue(rep["secondReceiptViewHidden"])


if __name__ == "__main__":
    unittest.main()
