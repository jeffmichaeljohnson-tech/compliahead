#!/opt/homebrew/bin/python3 -I
"""
Behavioral Verification Suite for Phase 5 — Pillar 3 (`apps/verification/`):
1. Hardware Fingerprint / Passkey RFC 8949 CBOR + WebAuthn Level 3 `ES256` (`P-256` `/usr/bin/openssl`)
2. Visual 3-Frame Screen-Chroma + Anti-OBS Virtual-Camera + 2D Spatial-Temporal Security Orb
3. Physical Gesture (`WINK_LEFT_EYE` / `THUMBS_UP` / Clamshell `AirPods` 100Hz IMU) & Spoken Lip-Sync ($r >= 0.75$)
4. ISO/IEC 18004 Reed-Solomon QR Encoder + 3-Mode Apple `.pkpass` (PKCS#7 DER signed) / HTML5 / Google Pass
5. Hardened Local/QR Mobile PWA Portal (`portal_server.py`) + `/usr/bin/swiftc -typecheck` on macOS/iOS/watchOS apps
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(ROOT / "tests"))

from apps.verification import (
    GuardianKeyStore,
    MultiModalVerificationPortal,
    b64url_encode,
    cose_p256_to_spki_pem,
    create_portal_http_server,
    decode_cbor,
    encode_cbor,
    encode_iso18004_qr_matrix,
    generate_compliance_wallet_pass,
    generate_multimodal_challenge,
    render_qr_svg,
    verify_multimodal_human_quorum,
    verify_physical_gesture_liveness,
    verify_spoken_intent_lipsync,
    verify_visual_screen_chroma_liveness,
    verify_webauthn_es256_assertion,
)
from guardian_enrollment_support import enroll_with_tty_approval
from engine import clean_subproc_env
from readiness.verifier import ast_anti_stub_violations


def _require_openssl() -> str:
    env_exe = os.environ.get("NOMOS42_OPENSSL_PATH", "").strip() if sys.platform == "win32" else ""
    exe = env_exe or shutil.which("openssl") or "/usr/bin/openssl"
    if not Path(exe).exists():
        raise unittest.SkipTest("openssl CLI required")
    return exe


def _ssl_env(tmp_dir: Path) -> dict[str, str]:
    extra = {"SYSTEMROOT": os.environ.get("SYSTEMROOT", "")} if sys.platform == "win32" else None
    return clean_subproc_env(tmp_dir, extra)


def _generate_p256_keypair_openssl(tmp_dir: Path) -> tuple[Path, str, bytes, bytes]:
    openssl = _require_openssl()
    """Generate real P-256 keypair via `/usr/bin/openssl` and extract X, Y 32-byte coordinates."""
    priv_pem = tmp_dir / "guardian_key.pem"
    pub_pem = tmp_dir / "guardian_pub.pem"
    pub_der = tmp_dir / "guardian_pub.der"
    subprocess.run(
        [openssl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv_pem)],
        env=_ssl_env(tmp_dir),
        stdin=subprocess.DEVNULL,
        timeout=60,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [openssl, "ec", "-in", str(priv_pem), "-pubout", "-out", str(pub_pem)],
        env=_ssl_env(tmp_dir),
        stdin=subprocess.DEVNULL,
        timeout=60,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [openssl, "ec", "-in", str(priv_pem), "-pubout", "-outform", "DER", "-out", str(pub_der)],
        env=_ssl_env(tmp_dir),
        stdin=subprocess.DEVNULL,
        timeout=60,
        check=True,
        capture_output=True,
    )
    der_bytes = pub_der.read_bytes()
    # Last 65 bytes of P-256 SPKI DER are 0x04 || X(32) || Y(32)
    uncompressed = der_bytes[-65:]
    assert uncompressed[0] == 0x04
    return priv_pem, pub_pem.read_text(encoding="utf-8"), uncompressed[1:33], uncompressed[33:65]


def _sign_es256_openssl(priv_pem: Path, payload: bytes, tmp_dir: Path) -> bytes:
    msg_p = tmp_dir / "msg.bin"
    sig_p = tmp_dir / "msg.sig"
    msg_p.write_bytes(payload)
    subprocess.run(
        [_require_openssl(), "dgst", "-sha256", "-sign", str(priv_pem), "-out", str(sig_p), str(msg_p)],
        env=_ssl_env(tmp_dir),
        stdin=subprocess.DEVNULL,
        timeout=60,
        check=True,
        capture_output=True,
    )
    return sig_p.read_bytes()


def _build_signed_webauthn_assertion(
    priv_pem: Path,
    cred_id: str,
    challenge_b64url: str,
    rp_id: str,
    origin: str,
    flags: int,
    sign_count: int,
    tmp_dir: Path,
) -> dict[str, str]:
    client_data = json.dumps(
        {"type": "webauthn.get", "challenge": challenge_b64url, "origin": origin, "crossOrigin": False},
        separators=(",", ":"),
    ).encode("utf-8")
    auth_data = hashlib.sha256(rp_id.encode("utf-8")).digest() + bytes([flags]) + struct.pack(">I", sign_count)
    signed_data = auth_data + hashlib.sha256(client_data).digest()
    der_sig = _sign_es256_openssl(priv_pem, signed_data, tmp_dir)
    return {
        "credential_id": cred_id,
        "client_data_json_b64url": b64url_encode(client_data),
        "authenticator_data_b64url": b64url_encode(auth_data),
        "signature_b64url": b64url_encode(der_sig),
    }


class TestPhase5MultiModalVerificationSuite(unittest.TestCase):
    def test_01_ast_anti_stub_and_pwa_xss_cleanliness(self) -> None:
        for mod_name in ("webauthn_crypto.py", "biometric_quorum_engine.py", "qr_and_wallet_pass.py", "portal_server.py"):
            violations = ast_anti_stub_violations(ROOT / "apps" / "verification" / mod_name)
            self.assertEqual(violations, [], f"AST anti-stub violations in {mod_name}: {violations}")

        pwa_html = (ROOT / "apps" / "verification" / "mobile_pwa" / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("inner" + "HTML", pwa_html)
        self.assertIn("createElement", pwa_html)
        self.assertIn("textContent", pwa_html)

    def test_02_cbor_cose_p256_and_webauthn_es256_hardware_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            priv_pem, pub_pem, x_coord, y_coord = _generate_p256_keypair_openssl(tdir)

            # RFC 8949 CBOR COSE_Key round-trip -> SPKI PEM must match OpenSSL's SPKI PEM!
            cose_map = {1: 2, 3: -7, -1: 1, -2: x_coord, -3: y_coord}
            cbor_bytes = encode_cbor(cose_map)
            decoded = decode_cbor(cbor_bytes)
            self.assertEqual(decoded[-2], x_coord)
            derived_pem = cose_p256_to_spki_pem(cbor_bytes)
            self.assertEqual(derived_pem.strip(), pub_pem.strip())

            store = GuardianKeyStore(tdir / "guardians.json")
            store.enroll_guardian("cred-touchid-01", derived_pem, initial_sign_count=1)

            challenge_b64 = b64url_encode(b"challenge-nonce-32-bytes-nomos42")
            valid_assertion = _build_signed_webauthn_assertion(
                priv_pem, "cred-touchid-01", challenge_b64, "localhost", "http://localhost:8421", 0x05, 2, tdir
            )
            res_ok = verify_webauthn_es256_assertion(valid_assertion, challenge_b64, "localhost", "http://localhost:8421", store)
            self.assertTrue(res_ok["verified"], f"Expected valid WebAuthn assertion: {res_ok}")

            # Replay / cloned sign_count (2 <= 2) must be rejected!
            res_clone = verify_webauthn_es256_assertion(valid_assertion, challenge_b64, "localhost", "http://localhost:8421", store)
            self.assertFalse(res_clone["verified"])
            self.assertIn("CLONED_AUTHENTICATOR_SIGN_COUNT", res_clone["reason"])

            # Missing UV=1 biometric flag (flags=0x01, UP only) must be rejected!
            no_uv = _build_signed_webauthn_assertion(
                priv_pem, "cred-touchid-01", challenge_b64, "localhost", "http://localhost:8421", 0x01, 3, tdir
            )
            res_nouv = verify_webauthn_es256_assertion(no_uv, challenge_b64, "localhost", "http://localhost:8421", store)
            self.assertFalse(res_nouv["verified"])
            self.assertEqual(res_nouv["reason"], "BIOMETRIC_USER_VERIFICATION_UV_FLAG_MISSING")

            # 1-bit signature tamper must be rejected by OpenSSL!
            valid_next = _build_signed_webauthn_assertion(
                priv_pem, "cred-touchid-01", challenge_b64, "localhost", "http://localhost:8421", 0x05, 4, tdir
            )
            raw_sig = bytearray(base64.urlsafe_b64decode(valid_next["signature_b64url"] + "==="))
            raw_sig[-1] ^= 0x01
            valid_next["signature_b64url"] = b64url_encode(bytes(raw_sig))
            res_tamper = verify_webauthn_es256_assertion(valid_next, challenge_b64, "localhost", "http://localhost:8421", store)
            self.assertFalse(res_tamper["verified"])
            self.assertEqual(res_tamper["reason"], "ES256_SIGNATURE_INVALID")

            # Playwright / Selenium virtual authenticator telemetry rejected!
            res_virt = verify_webauthn_es256_assertion(
                valid_next, challenge_b64, "localhost", "http://localhost:8421", store, {"navigator_webdriver": True}
            )
            self.assertFalse(res_virt["verified"])
            self.assertIn("VIRTUAL_AUTH", res_virt["reason"])

    def test_03_visual_chroma_anti_obs_gesture_airpods_and_lipsync_quorum(self) -> None:
        # OBS Virtual Camera must be blocked
        obs_res = verify_visual_screen_chroma_liveness(
            {"camera_device_label": "OBS Virtual Camera", "chroma_frames_rgb": [{"r": 80, "g": 160, "b": 160}] * 3}
        )
        self.assertFalse(obs_res["verified"])
        self.assertIn("VIRTUAL_CAMERA_BLOCKED", obs_res["reason"])

        # Static deepfake (no chroma shift across CYAN -> MAGENTA -> YELLOW) must be blocked
        static_res = verify_visual_screen_chroma_liveness(
            {"camera_device_label": "FaceTime HD Camera (Built-in)", "chroma_frames_rgb": [{"r": 130, "g": 130, "b": 130}] * 3}
        )
        self.assertFalse(static_res["verified"])

        # Cloned voice replay (correct words, unsynchronized lips r ~ 0) must be blocked
        clone_voice = verify_spoken_intent_lipsync(
            {
                "recognized_transcript": "Approve PUBLISH_RELEASE anchor falcon jade",
                "mouth_aperture_series": [0.12, 0.12, 0.12, 0.13, 0.12, 0.12, 0.12, 0.12],
                "audio_rms_series": [0.05, 0.65, 0.10, 0.80, 0.15, 0.72, 0.08, 0.60],
            },
            "Approve PUBLISH_RELEASE anchor falcon jade",
        )
        self.assertFalse(clone_voice["verified"])
        self.assertIn("VOICE_CLONE_OR_DESYNC_REJECTED", clone_voice["reason"])

        # Clamshell AirPods 100Hz IMU double-nod passes physical gesture gate
        imu_ok = verify_physical_gesture_liveness(
            {"gesture_type": "AIRPODS_IMU_NOD_TWICE", "pitch_degrees_series": [0.0, -14.5, -1.0, -13.2, 0.4]}
        )
        self.assertTrue(imu_ok["verified"])
        self.assertEqual(imu_ok["modality"], "GESTURE_AIRPODS_100HZ_IMU")

        # Full Combined Quorum (Hardware Passkey + Visual Screen-Chroma + Spoken Lip-Sync)
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            priv_pem, pub_pem, _, _ = _generate_p256_keypair_openssl(tdir)
            store = GuardianKeyStore()
            store.enroll_guardian("cred-enclave-99", pub_pem)
            ch = generate_multimodal_challenge("PUBLISH_RELEASE", ticket_id="TKT-DEMO")
            assertion = _build_signed_webauthn_assertion(
                priv_pem, "cred-enclave-99", ch["challenge_b64url"], "localhost", "http://localhost:8421", 0x05, 1, tdir
            )
            submission = {
                "human_dwell_ms": 2150.0,
                "webauthn_assertion": assertion,
                "visual_evidence": {
                    "camera_device_label": "FaceTime HD Camera (Built-in)",
                    "chroma_frames_rgb": [
                        {"r": 85, "g": 168, "b": 172},
                        {"r": 170, "g": 82, "b": 166},
                        {"r": 174, "g": 170, "b": 80},
                    ],
                    "observed_orb_track": ch["orb_trajectory"],
                },
                "audio_evidence": {
                    "recognized_transcript": ch["spoken_intent_phrase"],
                    "mouth_aperture_series": [0.10, 0.48, 0.14, 0.56, 0.12, 0.51, 0.11, 0.44],
                    "audio_rms_series": [0.08, 0.52, 0.12, 0.61, 0.10, 0.55, 0.09, 0.47],
                },
            }
            quorum = verify_multimodal_human_quorum(submission, ch, "localhost", "http://localhost:8421", store)
            self.assertTrue(quorum["quorum_verified"], f"Expected quorum verified: {quorum}")
            self.assertEqual(len(quorum["modalities_verified"]), 3)
            self.assertIn("AUDIO_SPOKEN_LIPSYNC", quorum["modalities_verified"])

    def test_04_iso18004_reed_solomon_qr_and_pkcs7_signed_apple_pkpass(self) -> None:
        mat = encode_iso18004_qr_matrix("https://nomos42.local/verify/TKT-123")
        self.assertGreaterEqual(len(mat), 25)
        # Verify 7x7 finder corners are dark (1) at outer perimeter
        self.assertEqual(mat[0][0], 1)
        self.assertEqual(mat[0][6], 1)
        self.assertEqual(mat[6][0], 1)
        svg = render_qr_svg("https://nomos42.local/verify/TKT-123")
        self.assertTrue(svg.startswith("<svg"))
        self.assertNotIn("http://", svg)

        _require_openssl()
        # Generate self-signed X.509 cert via OpenSSL to verify real PKCS#7 DER .pkpass signing!
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            key_p = tdir / "pass_key.pem"
            cert_p = tdir / "pass_cert.pem"
            subprocess.run(
                [
                    (shutil.which("openssl") or "/usr/bin/openssl"), "req", "-x509", "-newkey", "ec",
                    "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-keyout", str(key_p), "-out", str(cert_p),
                    "-days", "1", "-nodes", "-subj", "/CN=Nomos42PassSigner",
                ],
                env=clean_subproc_env(),
                stdin=subprocess.DEVNULL,
                timeout=60,
                check=True,
                capture_output=True,
            )
            bundle = generate_compliance_wallet_pass(
                project_name="Nomos-42 Sovereign App",
                compliance_tier="enterprise",
                merkle_root="a" * 64,
                verify_url="https://nomos42.local/verify",
                signer_cert_pem=cert_p,
                signer_key_pem=key_p,
            )
            self.assertTrue(bundle["apple_pkpass_pkcs7_signed"])
            self.assertTrue(bundle["google_pass_save_url"].startswith("https://pay.google.com/gp/v/save/"))
            with zipfile.ZipFile(io.BytesIO(bundle["apple_pkpass_bytes"]), "r") as zf:
                names = set(zf.namelist())
                self.assertTrue({"pass.json", "manifest.json", "icon.png", "logo.png", "signature"}.issubset(names))
                self.assertTrue(zf.read("icon.png").startswith(b"\x89PNG\r\n\x1a\n"))
                sig_der = zf.read("signature")
                man_raw = zf.read("manifest.json")
                self.assertEqual(sig_der[0], 0x30)  # ASN.1 DER SEQUENCE tag
                # Verify detached PKCS#7 signature against external manifest.json via OpenSSL!
                sig_f = tdir / "detached.sig"
                man_f = tdir / "manifest.json"
                sig_f.write_bytes(sig_der)
                man_f.write_bytes(man_raw)
                v_proc = subprocess.run(
                    [
                        (shutil.which("openssl") or "/usr/bin/openssl"), "smime", "-verify", "-binary",
                        "-inform", "DER", "-in", str(sig_f), "-content", str(man_f), "-noverify",
                    ],
                    env=clean_subproc_env(),
                    stdin=subprocess.DEVNULL,
                    timeout=60,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(v_proc.returncode, 0, f"Detached PKCS#7 verification failed: {v_proc.stderr}")

    def test_05_portal_server_csrf_dns_rebinding_content_length_and_quorum_dispatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            srv, portal = create_portal_http_server(port=8421, workspace_root=tdir, bind_and_activate=False)
            srv.server_close()

            # DNS rebinding blocked
            c_dns, _, _ = portal.dispatch_request("GET", "/api/challenge", {"Host": "evil.attacker.com"})
            self.assertEqual(c_dns, 403)

            # Negative & oversize Content-Length rejected
            c_neg, _, _ = portal.dispatch_request("POST", "/api/verify-quorum", {"Host": "localhost", "Content-Length": "-5"})
            self.assertEqual(c_neg, 400)
            c_big, _, _ = portal.dispatch_request("POST", "/api/verify-quorum", {"Host": "localhost", "Content-Length": "9999999"})
            self.assertEqual(c_big, 413)

            # Fetch challenge + CSRF token
            c_ch, _, body_ch = portal.dispatch_request("GET", "/api/challenge?semantic_target=DEPLOY_PROD", {"Host": "localhost:8421"})
            self.assertEqual(c_ch, 200)
            ch_pkg = json.loads(body_ch)
            csrf = ch_pkg["csrf_token"]
            ch = ch_pkg["challenge"]

            # Missing CSRF on POST must be rejected (403)
            c_nocsrf, _, _ = portal.dispatch_request("POST", "/api/wallet-pass", {"Host": "localhost:8421"}, b"{}")
            self.assertEqual(c_nocsrf, 403)

            # Enroll guardian + submit valid multi-modal quorum (Hardware Passkey + Screen-Chroma + Gesture Wink)
            priv_pem, pub_pem, _, _ = _generate_p256_keypair_openssl(tdir)
            hdrs_post = {"Host": "localhost:8421", "X-Nomos-CSRF": csrf}

            def post_enroll(payload: dict) -> tuple[int, dict]:
                code, _, raw = portal.dispatch_request("POST", "/api/enroll-guardian", hdrs_post, json.dumps(payload).encode("utf-8"))
                return code, json.loads(raw)

            c_enr, enr = enroll_with_tty_approval(post_enroll, tdir, {"credential_id": "cred-pwa-1", "public_key_spki_pem": pub_pem})
            self.assertEqual(c_enr, 200, enr)

            assertion = _build_signed_webauthn_assertion(
                priv_pem, "cred-pwa-1", ch["challenge_b64url"], "localhost", "http://localhost:8421", 0x05, 1, tdir
            )
            quorum_req = {
                "challenge_b64url": ch["challenge_b64url"],
                "human_dwell_ms": 1850.0,
                "webauthn_assertion": assertion,
                "visual_evidence": {
                    "camera_device_label": "Built-in iSight Camera",
                    "chroma_frames_rgb": [
                        {"r": 80, "g": 165, "b": 170},
                        {"r": 168, "g": 82, "b": 165},
                        {"r": 172, "g": 168, "b": 82},
                    ],
                },
                "gesture_evidence": {"gesture_type": "WINK_LEFT_EYE", "left_ear": 0.11, "right_ear": 0.29},
            }
            c_q, _, body_q = portal.dispatch_request("POST", "/api/verify-quorum", hdrs_post, json.dumps(quorum_req).encode("utf-8"))
            self.assertEqual(c_q, 200, body_q.decode("utf-8"))
            self.assertTrue(json.loads(body_q)["quorum_verified"])

    def test_06_native_swiftui_desktop_mobile_watch_typecheck_and_wearos_strongbox(self) -> None:
        if Path("/usr/bin/swiftc").exists():
            cache_dir = Path("/tmp/nomos_swift_cache")
            cache_dir.mkdir(parents=True, exist_ok=True)
            for swift_rel in (
                "apps/verification/macos_desktop/NomosVerifierApp.swift",
                "apps/verification/ios_companion/NomosMobileApp.swift",
                "apps/verification/watchos/NomosWatchApp.swift",
            ):
                proc = subprocess.run(
                    ["/usr/bin/swiftc", "-module-cache-path", str(cache_dir), "-typecheck", str(ROOT / swift_rel)],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=180,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"swiftc -typecheck failed on {swift_rel}: {proc.stderr}")

        wear_kt = (ROOT / "apps" / "verification" / "wearos" / "NomosWatchApprovalActivity.kt").read_text(encoding="utf-8")
        self.assertIn("setIsStrongBoxBacked", wear_kt)
        self.assertIn("SHA256withECDSA", wear_kt)

    def test_07_adversarial_cbor_truncation_p1363_0x30_nan_dwell_and_ttl(self) -> None:
        from apps.verification.biometric_quorum_engine import pearson_correlation
        from apps.verification.webauthn_crypto import raw_p1363_to_der_signature

        # 1. Truncated & astronomical CBOR headers must raise ValueError cleanly (never IndexError/struct.error/hang)
        for bad_cbor in (
            b"",
            b"\x18",
            b"\x19\x00",
            b"\x1a\x00\x01",
            b"\x1b\x00\x00\x00\x01",
            b"\x9b\xff\xff\xff\xff\xff\xff\xff\xff",
        ):
            with self.assertRaises(ValueError):
                decode_cbor(bad_cbor)

        # 2. Raw 64-byte IEEE P1363 signature with leading 0x30 byte must still convert to ASN.1 DER!
        p1363_leading_30 = b"\x30" + (b"\x11" * 31) + (b"\x22" * 32)
        der_conv = raw_p1363_to_der_signature(p1363_leading_30)
        self.assertGreater(len(der_conv), 64)
        self.assertEqual(der_conv[0], 0x30)
        self.assertEqual(der_conv[2], 0x02)

        # 3. IEEE-754 NaN / Inf bypass vectors must be rejected across dwell, chroma RGB, gesture EAR, and Pearson
        self.assertEqual(pearson_correlation([float("nan"), 1.0, 2.0, 3.0], [1.0, 2.0, 3.0, 4.0]), 0.0)
        nan_vis = verify_visual_screen_chroma_liveness(
            {"camera_device_label": "Built-in Camera", "chroma_frames_rgb": [{"r": float("nan"), "g": 180, "b": 180}] * 3}
        )
        self.assertFalse(nan_vis["verified"])
        nan_gest = verify_physical_gesture_liveness({"gesture_type": "WINK_LEFT_EYE", "left_ear": float("nan"), "right_ear": 0.3})
        self.assertFalse(nan_gest["verified"])

        store = GuardianKeyStore()
        ch = generate_multimodal_challenge("DEPLOY")
        nan_quorum = verify_multimodal_human_quorum({"human_dwell_ms": float("nan")}, ch, "localhost", "http://localhost:8421", store)
        self.assertFalse(nan_quorum["quorum_verified"])
        self.assertEqual(nan_quorum["failed_gate"], "COGNITIVE_DWELL_GATE")

        # 4. Expired challenge on portal_server returns 403 CHALLENGE_EXPIRED
        with tempfile.TemporaryDirectory() as tmp:
            portal = MultiModalVerificationPortal(tmp)
            _, _, body_ch = portal.dispatch_request("GET", "/api/challenge", {"Host": "localhost"})
            pkg = json.loads(body_ch)
            cid = pkg["challenge"]["challenge_b64url"]
            portal.active_challenges[cid]["issued_monotonic"] -= 999.0
            code_exp, _, exp_body = portal.dispatch_request(
                "POST",
                "/api/verify-quorum",
                {"Host": "localhost", "X-Nomos-CSRF": pkg["csrf_token"]},
                json.dumps({"challenge_b64url": cid}).encode("utf-8"),
            )
            self.assertEqual(code_exp, 403)
            self.assertIn("CHALLENGE_EXPIRED", exp_body.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
