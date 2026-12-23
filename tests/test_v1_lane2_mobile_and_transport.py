"""V1 Lane 2: zero-LAN optical `CA1.` receipts, the E2EE companion envelope, and the mobile/watch scaffolds."""

from __future__ import annotations

import base64
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from unittest import mock
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.command_center.server import CommandCenterStudio  # noqa: E402
from apps.verification.companion_receipt_verifier import canonical_companion_transcript  # noqa: E402
from apps.verification.optical_receipt_handoff import (  # noqa: E402
    COMPANION_RECEIPT_KEYS,
    decode_optical_companion_token,
    decode_optical_pairing_payload,
    encode_optical_companion_token,
    encode_optical_pairing_challenge_qr,
)
from cloud.vendor_compliance_api_ingestor import TokenBucketRateGovernor  # noqa: E402
from cloud.zk_companion_relay import (  # noqa: E402
    MAX_ENVELOPE_BYTES,
    CompanionEnvelopeReplayCache,
    CompanionRelayClient,
    open_companion_receipt_envelope,
    seal_companion_receipt_envelope,
    strict_json_object,
)
from engine import ScanContext  # noqa: E402
from engine.domains.oversight_audit_and_telemetry_engine import check_supplier_and_telemetry_endpoints  # noqa: E402
from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
try:  # direct `python3 -I tests/<file>.py` puts only ROOT on sys.path; `discover -s tests` puts tests/ there
    from tests.guardian_enrollment_support import enroll_with_tty_approval  # noqa: E402
except ModuleNotFoundError as exc:
    if exc.name not in ("tests", "tests.guardian_enrollment_support"):
        raise  # a module missing inside the helper is a real failure, not a sys.path difference
    from guardian_enrollment_support import enroll_with_tty_approval  # noqa: E402

inferred_anger_or_yelling: bool = False

OPENSSL = "/usr/bin/openssl"
VA = "apps/verification"
OWNED_FILES = (
    f"{VA}/optical_receipt_handoff.py", f"{VA}/portal_handoff_routes.py", f"{VA}/portal_verify_routes.py",
    "cloud/zk_companion_relay.py", f"{VA}/ios_companion/NomosMobileApp.swift", f"{VA}/ios_companion/Info.plist",
    f"{VA}/ios_companion/CompliAheadMobile.entitlements", f"{VA}/ios_companion/project.yml",
    f"{VA}/ios_companion/Package.swift", f"{VA}/watchos/NomosWatchApp.swift", f"{VA}/watchos/Info.plist",
    f"{VA}/watchos/CompliAheadWatch.entitlements", f"{VA}/wearos/NomosWatchApprovalActivity.kt",
    f"{VA}/wearos/settings.gradle.kts", f"{VA}/wearos/build.gradle.kts", f"{VA}/wearos/src/main/AndroidManifest.xml",
    f"{VA}/wearos/src/main/res/xml/network_security_config.xml", "tests/test_v1_lane2_mobile_and_transport.py",
)
LOC_CAPS = {f"{VA}/optical_receipt_handoff.py": 260, f"{VA}/portal_handoff_routes.py": 200, f"{VA}/portal_verify_routes.py": 240, "cloud/zk_companion_relay.py": 280}
DIFF = "ab" * 32


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _receipt(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {"challenge_b64url": "c" * 43, "credential_id": "cred", "ticket_id": "", "diff_sha256": DIFF, "selected_code": 42, "dwell_ms": 2000, "signature_b64url": "s" * 96}
    base.update(over)
    return base


class TestOpticalCodec(unittest.TestCase):
    def test_token_round_trips_the_exact_seven_keys(self) -> None:
        token = encode_optical_companion_token(_receipt())
        self.assertTrue(token.startswith("CA1."))
        out = decode_optical_companion_token(token)
        self.assertEqual(set(out), set(COMPANION_RECEIPT_KEYS))
        self.assertEqual(len(COMPANION_RECEIPT_KEYS), 7)
        self.assertEqual(out, _receipt())

    def test_malformed_tokens_are_refused(self) -> None:
        good = json.loads(base64.urlsafe_b64decode(encode_optical_companion_token(_receipt())[4:] + "=="))
        bad_bodies = [
            {**good, "selected_code": True}, {**good, "dwell_ms": 1850.0}, {**good, "extra": 1},
            {k: v for k, v in good.items() if k != "ticket_id"}, {**good, "credential_id": 7},
        ]
        for body in bad_bodies:
            with self.subTest(body=sorted(body)), self.assertRaises(ValueError):
                decode_optical_companion_token("CA1." + _b64url(json.dumps(body).encode()))
        dup = b'{"challenge_b64url":"a","challenge_b64url":"b"}'
        for token in ("CA2." + _b64url(b"{}"), "CA1.", "CA1.***", "CA1." + _b64url(dup), "CA1." + _b64url(b'{"dwell_ms":NaN}'), "CA1." + "A" * 5000, 7):
            with self.subTest(token=str(token)[:20]), self.assertRaises(ValueError):
                decode_optical_companion_token(token)

    def test_pairing_qr_is_iso18004_svg_and_never_carries_the_confirm_code(self) -> None:
        ch = {"challenge_b64url": "Q" * 43, "confirm_candidates": [11, 22, 33], "semantic_target": "PUBLISH_RELEASE", "ticket_id": ""}
        view = encode_optical_pairing_challenge_qr(ch, "k" * 22)
        self.assertEqual(ET.fromstring(view["optical_qr_svg"]).tag, "svg")
        self.assertIn(view["optical_qr_modules"], range(21, 42, 4))
        self.assertLessEqual(view["optical_payload_bytes"], 134)
        self.assertEqual(decode_optical_pairing_payload(view["optical_payload"])["n"], [11, 22, 33])
        for bad in ({**ch, "confirm_code": 22}, {**ch, "ticket_id": "T" * 65}, {**ch, "confirm_candidates": [1, 2, True]}):
            with self.assertRaises(ValueError):
                encode_optical_pairing_challenge_qr(bad)
        for payload in ('CA1P.{"c":"x","n":[1,2],"s":"","t":""}', 'CA1P.{"c":7,"n":[1,2,3],"s":"","t":""}', "CA1P.[]"):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                decode_optical_pairing_payload(payload)

    def test_strict_json_refuses_with_reason_codes_never_other_exceptions(self) -> None:
        for raw in (b"[" * 100000 + b"]" * 100000, b'{"a":' + b"1" * 5000 + b"}", b"\xff", b'{"a":Infinity}'):
            with self.subTest(raw=raw[:12]), self.assertRaisesRegex(ValueError, "^COMPANION_JSON_"):
                strict_json_object(raw)
        with self.assertRaises(ValueError):
            decode_optical_companion_token(encode_optical_companion_token(_receipt())[:4] + _b64url(json.dumps(_receipt(dwell_ms=2**64)).encode()))

    def test_cloud_relay_imports_first_without_a_cycle_into_apps(self) -> None:
        for module in ("cloud.zk_companion_relay", "apps.verification.optical_receipt_handoff", "apps.verification.portal_verify_routes"):
            code = f"import sys; sys.path.insert(0, sys.argv[1]); import {module}"
            proc = subprocess.run([sys.executable, "-I", "-c", code, str(ROOT)], capture_output=True, text=True, timeout=120, check=False)
            self.assertEqual(proc.returncode, 0, f"{module}: {proc.stderr[-800:]}")


class TestZkCompanionEnvelope(unittest.TestCase):
    SECRET = _b64url(b"\x07" * 16)

    def test_seal_open_round_trip_and_replay_refusal(self) -> None:
        env = seal_companion_receipt_envelope(_receipt(), self.SECRET)
        self.assertNotIn(DIFF, json.dumps(env))
        cache = CompanionEnvelopeReplayCache()
        self.assertEqual(open_companion_receipt_envelope(env, self.SECRET, replay_cache=cache), _receipt())
        with self.assertRaisesRegex(ValueError, "ENVELOPE_REPLAYED"):
            open_companion_receipt_envelope(env, self.SECRET, replay_cache=cache)

    def test_tampering_and_wrong_secret_fail_the_mac_before_decryption(self) -> None:
        env = seal_companion_receipt_envelope(_receipt(), self.SECRET)
        ct = bytearray(base64.urlsafe_b64decode(env["ciphertext_b64url"] + "=="))
        ct[0] ^= 1
        for bad, secret in (({**env, "ciphertext_b64url": _b64url(bytes(ct))}, self.SECRET), ({**env, "challenge_b64url": "d" * 43}, self.SECRET), (env, _b64url(b"\x08" * 16))):
            with self.assertRaisesRegex(ValueError, "ENVELOPE_AUTH_TAG_MISMATCH"):
                open_companion_receipt_envelope(bad, secret)
        for bad in ({**env, "extra": 1}, {**env, "v": True}, {**env, "ciphertext_b64url": "A" * (MAX_ENVELOPE_BYTES + 4)}, "x"):
            with self.assertRaises(ValueError):
                open_companion_receipt_envelope(bad, self.SECRET)

    def test_relay_client_is_https_only_opt_in_and_rate_governed(self) -> None:
        for url in ("ftp://relay.example", "https://u:p@relay.example", "https://relay.example/?q=1", "relay.example"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                CompanionRelayClient(url)
        env = seal_companion_receipt_envelope(_receipt(), self.SECRET)
        with self.assertRaises(PermissionError):
            CompanionRelayClient("https://relay.example").post_envelope(env)
        governor = TokenBucketRateGovernor(capacity=1.0, refill_per_sec=0.01)
        client = CompanionRelayClient("https://relay.example", enabled=True, governor=governor)
        governor.tokens = 0.0
        self.assertEqual(client.post_envelope(env)["reason"], "F36_TOKEN_BUCKET_THROTTLED")
        with mock.patch.dict(os.environ, {"HTTPS_PROXY": "https://proxy.lan.invalid:3128"}):
            control = urllib.request.build_opener()
            pinned = CompanionRelayClient("https://relay.example", enabled=True)
        has_proxy = lambda op: any(isinstance(h, urllib.request.ProxyHandler) for h in op.handlers)  # noqa: E731
        self.assertTrue(has_proxy(control))
        self.assertFalse(has_proxy(pinned._opener))
        https = [h for h in client._opener.handlers if isinstance(h, urllib.request.HTTPSHandler)]
        self.assertTrue(any(h._context.minimum_version >= __import__("ssl").TLSVersion.TLSv1_2 for h in https))


@unittest.skipUnless(Path(OPENSSL).is_file(), "openssl is required")
class TestStudioOpticalReleaseCeremony(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=os.path.realpath(tempfile.gettempdir()))
        self.addCleanup(self._tmp.cleanup)
        self.ws = Path(self._tmp.name)
        (self.ws / "src").mkdir()
        (self.ws / "src/app.py").write_text("x = 1\n", encoding="utf-8")
        self.ledger = PersistentWormLedgerFIM(self.ws)
        self.studio = CommandCenterStudio(workspace_root=self.ws, rp_id="localhost", origin="http://localhost:8433")
        self.hdrs = {"Host": "localhost:8433", "Origin": "http://localhost:8433", "X-CompliAhead-CSRF": self.studio.csrf_token}
        self.key = self.ws / "guardian.pem"
        subprocess.run([OPENSSL, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(self.key)], check=True, capture_output=True)
        pub = subprocess.run([OPENSSL, "ec", "-in", str(self.key), "-pubout"], check=True, capture_output=True, text=True).stdout
        code, body = enroll_with_tty_approval(lambda p: self._call("POST", "/api/enroll-guardian", p), self.ws, {"credential_id": "wrist-1", "public_key_spki_pem": pub})
        self.assertEqual(code, 200, body)
        cov = {"compliance_tier": "shield", "core_values_mode": "founder_default", "accountable_human_name": "Grace", "accountable_human_email": "grace@local.invalid", "covenant_confirmation": "I ACCEPT", "sign_covenant": True}
        self.assertEqual(self._call("POST", "/api/questionnaire-evaluate", cov)[0], 200)

    def _call(self, method: str, path: str, payload: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        body = json.dumps(payload).encode("utf-8") if payload is not None else b""
        code, _, raw = self.studio.dispatch_request(method, path, self.hdrs, body)
        return code, json.loads(raw)

    def _mint(self) -> tuple[dict[str, Any], dict[str, Any]]:
        code, minted = self._call("GET", "/api/challenge?semantic_target=PUBLISH_RELEASE")
        self.assertEqual(code, 200, minted)
        ch = minted["challenge"]
        code, peek = self._call("GET", f"/api/challenge?challenge_id={ch['challenge_b64url']}&optical=1")
        self.assertEqual(code, 200, peek)
        self.assertNotIn("confirm_code", peek["challenge"])
        self.assertNotIn('"confirm_code"', json.dumps(peek))
        pairing = decode_optical_pairing_payload(peek["optical"]["optical_payload"])
        self.assertEqual(pairing["c"], ch["challenge_b64url"])
        self.assertEqual((pairing["s"], pairing["t"]), ("PUBLISH_RELEASE", ""))
        self.studio.portal.active_challenges[ch["challenge_b64url"]]["issued_monotonic"] -= 3.0
        return ch, pairing

    def _signed(self, ch: dict[str, Any], code: int | None = None, dwell: int = 1850) -> dict[str, Any]:
        selected = ch["confirm_code"] if code is None else code
        transcript = canonical_companion_transcript(ch["challenge_b64url"], "", DIFF, selected, dwell)
        der = subprocess.run([OPENSSL, "dgst", "-sha256", "-sign", str(self.key)], input=transcript, check=True, capture_output=True).stdout
        return {"challenge_b64url": ch["challenge_b64url"], "credential_id": "wrist-1", "ticket_id": "", "diff_sha256": DIFF, "selected_code": selected, "dwell_ms": dwell, "signature_b64url": _b64url(der)}

    def _authorize(self, ch_id: str) -> tuple[int, dict[str, Any]]:
        anchor = self.ledger.create_checkpoint("LANE2_SEAL")
        snap = self._call("GET", "/api/os-layer/snapshot")[1]
        body = {"challenge_b64url": ch_id, "expected_seq_no": anchor["seq_no"], "expected_merkle_root": anchor["merkle_root"], "expected_workspace_digest": snap["workspace_digest"]}
        return self._call("POST", "/api/os-layer/authorize-release", body)

    def test_optical_token_authorizes_release_once(self) -> None:
        ch, _ = self._mint()
        token = encode_optical_companion_token(self._signed(ch))
        code, out = self._call("POST", "/api/companion-receipt", {"optical_token": token})
        self.assertEqual(code, 200, out)
        self.assertIs(out["receipt_verified"], True)
        self.assertIs(out["worm_ticket_approved"], False)
        code, rel = self._authorize(ch["challenge_b64url"])
        self.assertEqual(code, 200, rel)
        self.assertIs(rel["allowed"], True)
        self.assertEqual(rel["assurance_mode"], "COMPANION_QUORUM_VERIFIED")
        code, again = self._call("POST", "/api/companion-receipt", {"optical_token": token})
        self.assertEqual((code, again["reason"]), (400, "UNKNOWN_OR_REPLAYED_CHALLENGE"))
        self.assertEqual(self._authorize(ch["challenge_b64url"])[0], 403)

    def test_relay_envelope_authorizes_release_and_tampering_keeps_the_challenge(self) -> None:
        ch, pairing = self._mint()
        env = seal_companion_receipt_envelope(self._signed(ch), pairing["k"])
        tag = bytearray(base64.urlsafe_b64decode(env["tag_b64url"] + "="))
        tag[0] ^= 1
        code, out = self._call("POST", "/api/companion-receipt", {"zk_relay_envelope": {**env, "tag_b64url": _b64url(bytes(tag))}})
        self.assertEqual(code, 403, out)
        self.assertIn("ENVELOPE_AUTH_TAG_MISMATCH", out["reason"])
        self.assertIn(ch["challenge_b64url"], self.studio.portal.active_challenges)
        code, out = self._call("POST", "/api/companion-receipt", {"zk_relay_envelope": env})
        self.assertEqual(code, 200, out)
        code, again = self._call("POST", "/api/companion-receipt", {"zk_relay_envelope": env})
        self.assertEqual((code, again["reason"]), (400, "UNKNOWN_OR_REPLAYED_CHALLENGE"))
        self.assertEqual(self._authorize(ch["challenge_b64url"])[1].get("allowed"), True)

    def test_short_dwell_wrong_code_and_malformed_wrappers_are_refused(self) -> None:
        for dwell, pick_wrong, reason in ((1400, False, "COMPANION_DWELL_BELOW_MINIMUM"), (1850, True, "CONFIRM_CODE_MISMATCH")):
            ch, _ = self._mint()
            code_sel = next(c for c in ch["confirm_candidates"] if c != ch["confirm_code"]) if pick_wrong else None
            token = encode_optical_companion_token(self._signed(ch, code=code_sel, dwell=dwell))
            code, out = self._call("POST", "/api/companion-receipt", {"optical_token": token})
            self.assertEqual((code, out["reason"]), (403, reason))
            self.assertEqual(self._authorize(ch["challenge_b64url"])[0], 403)
        ch, _ = self._mint()
        for payload in ({"optical_token": "CA1.!!"}, {"optical_token": "x", "zk_relay_envelope": {}}, {"zk_relay_envelope": []}):
            code, out = self._call("POST", "/api/companion-receipt", payload)
            self.assertEqual(code, 400, out)
        self.assertEqual(self._call("POST", "/api/companion-receipt", {"zk_relay_envelope": {"challenge_b64url": ch["challenge_b64url"] + "x"}})[0], 400)
        self.assertEqual(self._call("POST", "/api/companion-receipt", {"zk_relay_envelope": {"challenge_b64url": ch["challenge_b64url"]}})[0], 400)
        unpaired = self._call("GET", "/api/challenge?semantic_target=PUBLISH_RELEASE")[1]["challenge"]
        stray = seal_companion_receipt_envelope(self._signed(unpaired), _b64url(b"\x01" * 16))
        code, out = self._call("POST", "/api/companion-receipt", {"zk_relay_envelope": stray})
        self.assertEqual((code, out["reason"]), (403, "ZK_RELAY_PAIRING_SECRET_UNKNOWN"))
        token = encode_optical_companion_token(self._signed(ch))
        with mock.patch.object(self.studio.portal, "_pin_guardians_beside_ledger", side_effect=OSError("disk")):
            self.assertEqual(self._call("POST", "/api/companion-receipt", {"optical_token": token})[0], 503)
        self.assertIn(ch["challenge_b64url"], self.studio.portal.active_challenges)
        self.assertEqual(self._call("POST", "/api/companion-receipt", {"optical_token": token})[0], 200)


class TestMobileScaffolds(unittest.TestCase):
    def _text(self, rel: str) -> str:
        return (ROOT / rel).read_text(encoding="utf-8")

    def test_owned_files_are_regular_files_within_loc_caps(self) -> None:
        for rel in OWNED_FILES:
            path = ROOT / rel
            with self.subTest(rel=rel):
                self.assertTrue(path.is_file() and not path.is_symlink(), rel)
                self.assertEqual(os.lstat(path).st_nlink, 1)
                if rel.endswith(".py"):
                    self.assertLessEqual(len(self._text(rel).splitlines()), LOC_CAPS.get(rel, 380))

    def test_plists_and_entitlements_parse_without_a_dtd(self) -> None:
        for rel in (f"{VA}/ios_companion/Info.plist", f"{VA}/ios_companion/CompliAheadMobile.entitlements", f"{VA}/watchos/Info.plist", f"{VA}/watchos/CompliAheadWatch.entitlements"):
            with self.subTest(rel=rel):
                self.assertNotIn("<!DOCTYPE", self._text(rel))
                self.assertIsInstance(plistlib.loads((ROOT / rel).read_bytes(), fmt=plistlib.FMT_XML), dict)
        ios = plistlib.loads((ROOT / VA / "ios_companion/Info.plist").read_bytes())
        self.assertIn("NSCameraUsageDescription", ios)
        self.assertNotIn("NSAllowsArbitraryLoads", json.dumps(ios))
        self.assertIs(plistlib.loads((ROOT / VA / "watchos/Info.plist").read_bytes())["WKApplication"], True)

    def test_android_xml_parses_and_network_config_is_loopback_only(self) -> None:
        manifest = ET.fromstring(self._text(f"{VA}/wearos/src/main/AndroidManifest.xml"))
        self.assertEqual(manifest.tag, "manifest")
        nsc_text = self._text(f"{VA}/wearos/src/main/res/xml/network_security_config.xml")
        self.assertNotIn("android:", nsc_text)
        nsc = ET.fromstring(nsc_text)
        self.assertEqual(nsc.find("base-config").get("cleartextTrafficPermitted"), "false")  # type: ignore[union-attr]
        cleartext = {d.text for cfg in nsc.findall("domain-config") if cfg.get("cleartextTrafficPermitted") == "true" for d in cfg.findall("domain")}
        self.assertEqual(cleartext, {"localhost", "127.0.0.1"})
        gradle = self._text(f"{VA}/wearos/build.gradle.kts")
        self.assertIn('layout.buildDirectory.dir("generated/manifests")', gradle)
        self.assertIn("compileSdk = 35", gradle)
        self.assertIn("targetSdk = 35", gradle)

    def test_zero_s15_plaintext_transport_and_zero_lan_listeners(self) -> None:
        for rel in OWNED_FILES:
            text = self._text(rel)
            ctx = ScanContext(action_type="CLI_AUDIT", tool_name="lane2", target_path=rel, content_text=text)
            codes = [f.code for f in check_supplier_and_telemetry_endpoints(ctx)]
            with self.subTest(rel=rel):
                self.assertNotIn("S15_BYOC_PLAINTEXT_TRANSPORT", codes)
                self.assertNotIn("0.0.0" + ".0", text)
                self.assertIsNone(re.search(r"[A-Za-z0-9-]\.local\b(?!host)", text), rel)

    def test_companion_parity_locks_and_ca1_helpers_are_present(self) -> None:
        mobile, watch, desk = (self._text(f"{VA}/{p}") for p in ("ios_companion/NomosMobileApp.swift", "watchos/NomosWatchApp.swift", "macos_desktop/NomosVerifierApp.swift"))
        block = re.compile(r"private func canonicalCompanionTranscript\(.*?\n}\n", re.S)
        self.assertEqual(len({block.search(t).group(0) for t in (mobile, watch, desk)}), 1)  # type: ignore[union-attr]
        for text in (mobile, watch):
            for needle in ("URLSession.shared", "api/companion-receipt", '"COMPLIAHEAD-COMPANION-V1"', '"CA1."'):
                self.assertIn(needle, text)
        self.assertIn("CIQRCodeGenerator", mobile)
        self.assertIn("currentDwellMilliseconds()", watch)
        self.assertNotIn("dwellMs: 1850.0", watch)
        kotlin = self._text(f"{VA}/wearos/NomosWatchApprovalActivity.kt")
        for needle in ("package org.compliahead.watch", "BiometricPrompt.CryptoObject(prepared)", "result.cryptoObject?.signature", '"CA1."'):
            self.assertIn(needle, kotlin)
        self.assertNotIn("initSign(entry.privateKey)\n            update", kotlin)

    @unittest.skipUnless(Path("/usr/bin/swiftc").is_file(), "swiftc is required")
    def test_swift_sources_parse(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for rel in (f"{VA}/ios_companion/NomosMobileApp.swift", f"{VA}/watchos/NomosWatchApp.swift", f"{VA}/ios_companion/Package.swift"):
                env = {**os.environ, "CLANG_MODULE_CACHE_PATH": tmp}
                proc = subprocess.run(["/usr/bin/swiftc", "-parse", str(ROOT / rel)], capture_output=True, text=True, timeout=300, check=False, cwd=tmp, env=env)
                self.assertEqual(proc.returncode, 0, f"{rel}: {proc.stderr[-1500:]}")

    @unittest.skipUnless(shutil.which("xcodegen"), "xcodegen is required")
    def test_xcodegen_spec_declares_both_targets(self) -> None:
        spec = self._text(f"{VA}/ios_companion/project.yml")
        for needle in ("CompliAheadMobile:", "CompliAheadWatch:", 'iOS: "17.0"', 'watchOS: "10.0"', "INFOPLIST_FILE", "CODE_SIGN_ENTITLEMENTS"):
            self.assertIn(needle, spec)


if __name__ == "__main__":
    unittest.main()
