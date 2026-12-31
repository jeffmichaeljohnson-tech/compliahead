"""Wave 1B (real C2PA 2.1 JUMBF/COSE/hash verifier) & Wave 1D (non-Git publish shims) tests."""

from __future__ import annotations

import base64
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.command_center.surface_routes import inspect_media_bytes  # noqa: E402
from apps.verification.c2pa_jumbf_parser import verify_c2pa_media  # noqa: E402
from bootstrap.publish_shims import (  # noqa: E402
    exec_shimmed_command,
    install_publish_shims,
    publish_shims_status,
    uninstall_publish_shims,
)

C2PATOOL = shutil.which("c2patool") or ("/opt/homebrew/bin/c2patool" if Path("/opt/homebrew/bin/c2patool").is_file() else "")
TINY_JPG = bytes.fromhex(
    "ffd8ffe000104a46494600010100000100010000ffdb004300030202030202030303030403030405"
    "0805050404050a070706080c0a0c0c0b0a0b0b0d0e12100d0e110e0b0b1016101113141515150c0f"
    "171816141812141514ffc0000b080001000101011100ffc400140001000000000000000000000000"
    "00000009ffc40014100100000000000000000000000000000000ffda0008010100003f00d2cf20ffd9"
)
TINY_PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=")


def _sign_with_c2patool(tmp: Path, ext: str, data: bytes) -> bytes:
    src, dst, mf = tmp / f"in.{ext}", tmp / f"out.{ext}", tmp / "manifest.json"
    src.write_bytes(data)
    mf.write_text(json.dumps({
        "alg": "es256",
        "claim_generator": "CompliAheadWave1B/1.0",
        "assertions": [{"label": "c2pa.actions", "data": {"actions": [{"action": "c2pa.created", "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"}]}}],
    }), encoding="utf-8")
    proc = subprocess.run([C2PATOOL, str(src), "-m", str(mf), "-o", str(dst), "-f"], capture_output=True, text=True, encoding="utf-8", check=False)
    assert proc.returncode == 0, f"c2patool failed ({proc.returncode}): {proc.stdout} {proc.stderr}"
    return dst.read_bytes()


def _seed_ws(dst: Path, profile: str = "builder") -> Path:
    for rel in ("governance/CORE-VALUES-MASTER.md", "governance/AIMS_AND_GDPR_CHARTER.json", "standards/domain_rules.json"):
        t = dst / rel
        t.parent.mkdir(parents=True, exist_ok=True)
        t.write_bytes((ROOT / rel).read_bytes())
    cfg = dst / ".nomos42_data" / "policy_profile.json"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(json.dumps({"active_profile": profile}), encoding="utf-8")
    return dst


@unittest.skipUnless(bool(C2PATOOL), "c2patool required for real C2PA 2.1 signing tests")
class TestWave1BC2paRealVerification(unittest.TestCase):
    def test_valid_jpeg_and_png_verify_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            for ext, raw_in in (("jpg", TINY_JPG), ("png", TINY_PNG)):
                signed = _sign_with_c2patool(p, ext, raw_in)
                res = verify_c2pa_media(signed)
                self.assertTrue(res["jumbf_present"], res)
                self.assertTrue(res["cose_signature_verified"], res)
                self.assertTrue(res["data_hash_verified"], res)
                self.assertTrue(res["claim_assertion_hash_verified"], res)
                self.assertTrue(res["signature_validated"], res)
                self.assertFalse(res["pki_chain_verified"])
                self.assertEqual(res["pki_reason"], "PKI_TRUST_ANCHORS_NOT_CONFIGURED")
                self.assertIn("c2patool", res["claim_generator"])
                self.assertIn("c2pa.hash.data", res["assertion_labels"])
                api_res = inspect_media_bytes(signed, f"sample.{ext}")
                self.assertTrue(api_res["signature_validated"], api_res)

    def test_tampered_pixels_and_signature_and_trust_anchor_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            signed = _sign_with_c2patool(Path(td), "jpg", TINY_JPG)
            bad_px = bytearray(signed)
            bad_px[-4] ^= 0x01
            r_px = verify_c2pa_media(bytes(bad_px))
            self.assertFalse(r_px["data_hash_verified"])
            self.assertFalse(r_px["signature_validated"])

            sig_pos = signed.find(b"c2cs")
            self.assertGreater(sig_pos, 0)
            bad_sig = bytearray(signed)
            bad_sig[sig_pos + 100] ^= 0x01
            r_sig = verify_c2pa_media(bytes(bad_sig))
            self.assertFalse(r_sig["cose_signature_verified"])
            self.assertFalse(r_sig["signature_validated"])

            r_pki = verify_c2pa_media(signed, trust_anchors_pem=b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", trust_anchors_reason="OK")
            self.assertFalse(r_pki["pki_chain_verified"])
            self.assertFalse(r_pki["signature_validated"])

    def test_unsigned_and_malformed_jumbf_fail_closed(self) -> None:
        self.assertFalse(verify_c2pa_media(TINY_PNG)["signature_validated"])
        self.assertFalse(verify_c2pa_media(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x08caBXbad!XXXX")["signature_validated"])

    def test_unreadable_trust_anchors_and_non_detached_cose_fail_closed(self) -> None:
        from apps.verification.c2pa_jumbf_parser import _p1363_to_der, _verify_cose_sign1
        from apps.verification.cbor_codec import encode_cbor
        with tempfile.TemporaryDirectory() as td:
            signed = _sign_with_c2patool(Path(td), "jpg", TINY_JPG)
            r_unr = verify_c2pa_media(signed, trust_anchors_pem=b"", trust_anchors_reason="PKI_TRUST_ANCHORS_UNREADABLE")
            self.assertFalse(r_unr["signature_validated"])
            self.assertEqual(r_unr["pki_reason"], "PKI_TRUST_ANCHORS_UNREADABLE")
        fake_cose = encode_cbor([encode_cbor({1: -7}), {}, b"inline-forged", b"\x00" * 64])
        r_nd = _verify_cose_sign1(fake_cose, b"real-claim", b"", "PKI_TRUST_ANCHORS_NOT_CONFIGURED")
        self.assertFalse(r_nd["cose_signature_verified"])
        self.assertIn("COSE_SIGN1_NON_DETACHED_PAYLOAD_REJECTED", r_nd["errors"])
        self.assertTrue(_p1363_to_der(b"\x01" * 96, 96).startswith(b"\x30"))
        self.assertTrue(_p1363_to_der(b"\x01" * 132, 132).startswith(b"\x30"))


class TestWave1DPublishShims(unittest.TestCase):
    def test_install_block_passthrough_and_uninstall(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            ws = _seed_ws(base / "ws", profile="builder")
            (ws / "src").mkdir()
            (ws / "src" / "leak.py").write_text("OPENAI_API_KEY = 'sk-" + ("A" * 32) + "'\n", encoding="utf-8")
            shim_dir = base / "shims"
            fake_bin = base / "fake_bin"
            fake_bin.mkdir()
            marker = base / "ran.log"
            fake_npm = fake_bin / "npm"
            fake_npm.write_text(f"#!/bin/sh\necho \"$@\" >> {marker}\nexit 0\n", encoding="utf-8")
            os.chmod(fake_npm, stat.S_IRWXU)

            inst = install_publish_shims(ws, shim_dir=shim_dir, tools=("npm",))
            self.assertTrue(inst["installed"])
            self.assertEqual(publish_shims_status(ws, shim_dir=shim_dir)["installed_tools"], ["npm"])
            foreign = shim_dir / "keep_me"
            foreign.write_text("custom", encoding="utf-8")

            env = dict(os.environ)
            env["PATH"] = f"{shim_dir}{os.pathsep}{fake_bin}{os.pathsep}{env.get('PATH', '')}"

            if os.name != "nt":
                p_test = subprocess.run([str(shim_dir / "npm"), "test"], env=env, capture_output=True, text=True, check=False)
                self.assertEqual(p_test.returncode, 0, p_test.stderr)
                self.assertIn("test", marker.read_text(encoding="utf-8"))

                p_blk = subprocess.run([str(shim_dir / "npm"), "publish"], env=env, capture_output=True, text=True, check=False)
                self.assertEqual(p_blk.returncode, 2)
                self.assertNotIn("publish", marker.read_text(encoding="utf-8"))

                rc_dry, rep_dry = exec_shimmed_command(["npm", "test"], workspace_root=ws, shim_dir=shim_dir, dry_run=True)
                self.assertEqual(rc_dry, 0)
                self.assertTrue(rep_dry["dry_run"])

            un = uninstall_publish_shims(ws, shim_dir=shim_dir)
            self.assertIn("npm", un["removed"])
            self.assertTrue(foreign.is_file())

            victim = base / "victim"
            victim.mkdir()
            (victim / "manifest.json").write_text("{}", encoding="utf-8")
            sym_shim = base / "sym_shims"
            sym_shim.symlink_to(victim)
            with self.assertRaises(PermissionError):
                install_publish_shims(ws, shim_dir=sym_shim, tools=("npm",))
            with self.assertRaises(PermissionError):
                uninstall_publish_shims(ws, shim_dir=sym_shim)
            self.assertTrue((victim / "manifest.json").is_file())

    def test_cli_publish_shims_status(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proc = subprocess.run(
                [sys.executable, "-I", "-B", str(ROOT / "bootstrap" / "cli_main.py"), "publish-shims", "status", "--workspace", td],
                cwd=str(ROOT), capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertFalse(json.loads(proc.stdout)["installed"])


if __name__ == "__main__":
    unittest.main()
