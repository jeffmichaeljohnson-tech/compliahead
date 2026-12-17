"""Track A Adversarial Past-Work Refactor Suite (`tests/test_past_work_refactor_track_a.py`).

Covers:
1. CLI v1 regressions (`COMPLIAHEAD_TRADEMARK_API_KEY` header forwarding + CRLF refusal, `verify-binder --authority-pub`,
   and `_read_regular` symlink refusal).
2. Full 256-bit P-256 `(qx, qy)` coordinate pinning in `apps/autopilot/binder_verifier.py` beyond 128-bit `key_id`.
3. `updater_manifest_builder.py`, `fs_atomic_writer.py`, `guardian_keystore.py`, and `zk_crypto.py` `win32` portability.
4. Zero `.nomos42_data/tmp` repo residue (`zk_crypto.py`, `cose_spki.py`), `oracle_runner.py` import-time umask safety,
   and `patches/apply_protected_wiring.py` preservation of Win32 lock/TTY transforms.
5. Tauri Rust cross-OS `compliahead_runtime` bundle candidates, Windows Python discovery, and `unittest -t .` discovery.
"""

from __future__ import annotations

import ast, contextlib, io, json, ntpath, os, re, shutil, stat, subprocess, sys, tempfile, unittest, zipfile  # noqa: E401
from pathlib import Path
from typing import Iterator
from unittest import mock

ROOT, TESTS_DIR = Path(__file__).resolve().parents[1], Path(__file__).resolve().parent
sys.path[:0] = [p for p in (str(ROOT), str(TESTS_DIR)) if p not in sys.path]

from apps.autopilot.binder_organizer import AutopilotOrganizer  # noqa: E402
from apps.autopilot.binder_templates import MANIFEST_SIGNATURE_NAME  # noqa: E402
from apps.autopilot.binder_verifier import MANIFEST_NAME, verify_binder_zip, verify_manifest_signature  # noqa: E402
from apps.desktop_shell import updater_manifest_builder as bld, updater_verifier as uv  # noqa: E402
from apps.verification.cose_spki import raw_p1363_to_der_signature, verify_ecdsa_p256_sha256_openssl  # noqa: E402
from apps.verification.guardian_keystore import GuardianKeyStore  # noqa: E402
from bootstrap import cli_main  # noqa: E402
from bootstrap.authority_signer import generate_private_pem, public_point_from_pem, sign_with_pem  # noqa: E402
from bootstrap.fs_atomic_writer import write_regular_file_atomic  # noqa: E402
from cloud.zk_crypto import _write_pem_0600, derive_p256_ecdh_shared_key, generate_p256_ephemeral_keypair  # noqa: E402
from engine import PINNED_SYSTEM_BINARIES  # noqa: E402
from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
from engine.ledger_verify import write_authority_pub  # noqa: E402
from engine.p256_verify import p256_key_id  # noqa: E402
from patches import apply_protected_wiring as wiring  # noqa: E402
from patches.staged.integrity_ledger_v23_win32_lock import MARKER as IL_WIN32_MARKER, render_win32_safe_integrity_ledger  # noqa: E402
from patches.staged.stepup_review_v23_win32_tty import NEW_OPEN as TTY_WIN32_MARKER, transform_nomos_win32_tty  # noqa: E402

inferred_anger_or_yelling: bool = False
PY = "/opt/homebrew/bin/python3" if Path("/opt/homebrew/bin/python3").is_file() else sys.executable
OPENSSL = PINNED_SYSTEM_BINARIES["openssl"]
TRACK_A_CAPS: dict[str, int] = {
    "bootstrap/cli_v1_helpers.py": 380,
    "bootstrap/cli_v1_commands.py": 380,
    "bootstrap/fs_atomic_writer.py": 380,
    "apps/autopilot/binder_verifier.py": 350,
    "apps/desktop_shell/updater_manifest_builder.py": 240,
    "apps/verification/cose_spki.py": 380,
    "apps/verification/guardian_keystore.py": 380,
    "cloud/zk_crypto.py": 380,
    "patches/apply_protected_wiring.py": 380,
    "standards/acceptance_oracles/oracle_runner.py": 260,
    "tests/test_v1_wave3_lane1_ceremony_pki_and_win32.py": 380,
    "tests/test_past_work_refactor_track_a.py": 380,
}


@contextlib.contextmanager
def _without_os_attrs(*names: str) -> Iterator[None]:
    saved = {n: getattr(os, n) for n in names if hasattr(os, n)}
    try:
        for n in saved:
            delattr(os, n)
        yield
    finally:
        for n, val in saved.items():
            setattr(os, n, val)


def _run_cli_inproc(ws: Path, *argv: str, env_extra: dict[str, str] | None = None) -> tuple[int, dict]:
    buf = io.StringIO()
    merged = {**os.environ, "COMPLIAHEAD_ROOT": str(ws), **(env_extra or {})}
    with mock.patch.dict(os.environ, merged, clear=True), contextlib.redirect_stdout(buf):
        rc = cli_main.main(list(argv))
    return rc, json.loads(buf.getvalue())


@unittest.skipUnless(Path(OPENSSL).is_file(), "openssl required")
class TestCliRegressionsAndBinderCoordinatePinning(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = Path(tempfile.mkdtemp(prefix="track_a_cli_"))
        cls.addClassCleanup(shutil.rmtree, cls.tmp, True)
        cls.ws = cls.tmp / "ws"
        cls.ws.mkdir(mode=0o700)
        (cls.ws / "README.md").write_text("# track-a\n", encoding="utf-8")
        PersistentWormLedgerFIM(cls.ws).create_checkpoint()
        cls.pem_a = generate_private_pem(cls.ws)
        qx_a, qy_a = public_point_from_pem(cls.ws, cls.pem_a)
        cls.pub_a = {"alg": "ES256", "qx": qx_a, "qy": qy_a, "key_id": p256_key_id(qx_a, qy_a)}
        cls.pem_b = generate_private_pem(cls.ws)
        qx_b, qy_b = public_point_from_pem(cls.ws, cls.pem_b)
        cls.pub_b = {"alg": "ES256", "qx": qx_b, "qy": qy_b, "key_id": p256_key_id(qx_b, qy_b)}
        signer_a = (dict(cls.pub_a), lambda m: sign_with_pem(cls.ws, cls.pem_a, m))
        cls.signed_zip = cls.tmp / "signed_pack.zip"
        cls.signed_zip.write_bytes(AutopilotOrganizer(cls.ws).build_auditor_pack_zip_bytes(authority_signer=signer_a))

    def test_trademark_docket_forwards_uspto_and_euipo_api_keys_and_refuses_crlf(self) -> None:
        docket_bytes = json.dumps({"markText": "COMPLIAHEAD", "serialNumber": "97123456"}).encode("utf-8")
        with mock.patch("cloud.trademark_docket_oracles.default_https_get", return_value=(200, {"content-type": "application/json"}, docket_bytes)) as net:
            rc, out = _run_cli_inproc(
                self.ws, "trademark-docket", "--candidate", "CompliAhead", "--registry", "USPTO", "--serial", "97123456",
                "--enable-network", env_extra={"COMPLIAHEAD_TRADEMARK_API_KEY": "uspto-token-1"},
            )
            self.assertEqual((rc, out["ok"], out["legal_conclusion"], net.call_args.args[1].get("USPTO-API-KEY")), (0, True, False, "uspto-token-1"))
            rc2, _ = _run_cli_inproc(
                self.ws, "trademark-docket", "--candidate", "CompliAhead", "--registry", "EUIPO", "--serial", "97123456",
                "--enable-network", env_extra={"COMPLIAHEAD_TRADEMARK_API_KEY": "euipo-client-9"},
            )
            self.assertEqual((rc2, net.call_args.args[1].get("X-IBM-Client-Id")), (0, "euipo-client-9"))
            before_calls = net.call_count
            for bad_key in ("hdr\ninject", "trailing\r\n", "ctrl\x07char"):
                rc_bad, out_bad = _run_cli_inproc(
                    self.ws, "trademark-docket", "--candidate", "CompliAhead", "--registry", "USPTO", "--serial", "97123456",
                    "--enable-network", env_extra={"COMPLIAHEAD_TRADEMARK_API_KEY": bad_key},
                )
                self.assertEqual((rc_bad, out_bad["ok"], out_bad["refusal"]), (2, False, "DOCKET_API_KEY_INVALID"))
            self.assertEqual(net.call_count, before_calls)

    def test_verify_binder_cli_authority_pub_positive_and_adversarial_refusals(self) -> None:
        aud_ws = self.tmp / "clean_auditor"
        aud_ws.mkdir(mode=0o700, exist_ok=True)
        pub_file = self.tmp / "authority_pub.json"
        pub_file.write_text(json.dumps(self.pub_a), encoding="utf-8")
        for arg in (json.dumps(self.pub_a), str(pub_file)):
            rc, out = _run_cli_inproc(aud_ws, "verify-binder", str(self.signed_zip), "--authority-pub", arg)
            self.assertEqual((rc, out["verification_status"], out["manifest_authenticated"], out["conformity_claimed"]), (0, "SIGNED_INTEGRITY_VERIFIED", True, False))
        sym_pub = self.tmp / "sym_pub.json"
        if not os.path.lexists(sym_pub):
            os.symlink(pub_file, sym_pub)
        rc_sym, out_sym = _run_cli_inproc(aud_ws, "verify-binder", str(self.signed_zip), "--authority-pub", str(sym_pub))
        self.assertEqual((rc_sym, out_sym["refusal"]), (2, "INPUT_NOT_REGULAR_FILE"))
        rc_wrong, out_wrong = _run_cli_inproc(aud_ws, "verify-binder", str(self.signed_zip), "--authority-pub", json.dumps(self.pub_b))
        self.assertEqual((rc_wrong, out_wrong["integrity_ok"], out_wrong["manifest_signature"]["signer_matches_pinned_key"]), (2, False, False))
        rc_coord, out_coord = _run_cli_inproc(aud_ws, "verify-binder", str(self.signed_zip), "--authority-pub", json.dumps({"qx": "zz", "qy": "0" * 64}))
        self.assertEqual((rc_coord, out_coord["refusal"]), (2, "AUTHORITY_PUB_COORDINATES_INVALID"))
        rc_alg, out_alg = _run_cli_inproc(aud_ws, "verify-binder", str(self.signed_zip), "--authority-pub", json.dumps({**self.pub_a, "alg": "RS256"}))
        self.assertEqual((rc_alg, out_alg["refusal"]), (2, "AUTHORITY_PUB_COORDINATES_INVALID"))
        rc_kid, out_kid = _run_cli_inproc(aud_ws, "verify-binder", str(self.signed_zip), "--authority-pub", json.dumps(self.pub_a), "--expected-key-id", "f" * 32)
        self.assertEqual((rc_kid, out_kid["refusal"]), (2, "AUTHORITY_PUB_KEY_ID_MISMATCH"))

    def test_binder_verifier_pins_full_256bit_coordinates_beyond_128bit_key_id(self) -> None:
        raw_pack = self.signed_zip.read_bytes()
        with zipfile.ZipFile(io.BytesIO(raw_pack)) as zf:
            man_raw, sig_raw = zf.read(MANIFEST_NAME), zf.read(MANIFEST_SIGNATURE_NAME)
        good = verify_manifest_signature(man_raw, sig_raw, self.pub_a["key_id"], (self.pub_a["qx"], self.pub_a["qy"]))
        self.assertEqual((good["valid"], good["signer_matches_pinned_key"]), (True, True))
        flipped_qy = ("0" if self.pub_a["qy"][0] != "0" else "1") + self.pub_a["qy"][1:]
        collision_sim = verify_manifest_signature(man_raw, sig_raw, self.pub_a["key_id"], (self.pub_a["qx"], flipped_qy))
        self.assertEqual((collision_sim["valid"], collision_sim["signer_matches_pinned_key"]), (True, False))
        bad_pub_res = verify_binder_zip(raw_pack, self.ws, authority_pub={"alg": "INVALID"})
        self.assertEqual((bad_pub_res["integrity_ok"], bad_pub_res["error"]), (False, "VERIFIER_FAILED_CLOSED:ValueError"))
        enrolled_ws = self.tmp / "enrolled_ws"
        (enrolled_ws / ".nomos42_data" / "anchors").mkdir(parents=True, exist_ok=True)
        write_authority_pub(enrolled_ws / ".nomos42_data" / "anchors" / "fim_authority_pub.json", {**self.pub_b, "store": "external"})
        mismatch = verify_binder_zip(raw_pack, enrolled_ws)
        self.assertEqual((mismatch["integrity_ok"], mismatch["manifest_signature"]["signer_matches_pinned_key"]), (False, False))


@unittest.skipUnless(Path(OPENSSL).is_file(), "openssl required")
class TestWin32PortabilityAcrossUpdaterAndStores(unittest.TestCase):
    def test_updater_manifest_builder_succeeds_under_simulated_win32_without_posix_apis(self) -> None:
        with tempfile.TemporaryDirectory(prefix="track_a_w32_") as tmp_s:
            tmp = Path(tmp_s)
            ws, keys, rel = tmp / "ws", tmp / "keys", tmp / "rel"
            for d in (ws, keys, rel):
                d.mkdir(mode=0o700)
            pem = generate_private_pem(ws)
            key_file, pub_pem = keys / "rel.key", keys / "rel.pub.pem"
            key_file.write_bytes(pem)
            os.chmod(key_file, 0o600)
            subprocess.run([OPENSSL, "ec", "-in", str(key_file), "-pubout", "-out", str(pub_pem)], check=True, capture_output=True, timeout=15)
            art = rel / "CompliAhead_23.0.0_windows-x86_64.msi"
            art.write_bytes(b"msi-payload-bytes" * 32)
            out_json = tmp / "out" / "latest.json"
            url = "https://github.com/compliahead/compliahead/releases/download/v23.0.0/CompliAhead_23.0.0_windows-x86_64.msi"
            with (
                mock.patch.object(sys, "platform", "win32"),
                mock.patch.dict(os.environ, {**os.environ, "NOMOS42_OPENSSL_PATH": OPENSSL}),
                _without_os_attrs("O_NOFOLLOW", "getuid", "fchmod"),
            ):
                self.assertFalse(hasattr(os, "O_NOFOLLOW") or hasattr(os, "getuid") or hasattr(os, "fchmod"))
                res = bld.build_signed_updater_manifest(
                    version="23.0.0", pub_date="2026-11-01T00:00:00Z", notes="Win32 portable",
                    artifacts={"windows-x86_64": (art, url)}, workspace_root=ws, key_file=key_file, pubkey_pem=pub_pem, output_path=out_json,
                )
            self.assertTrue(res["self_verified"] and out_json.is_file())
            if sys.platform != "win32": self.assertEqual(stat.S_IMODE(os.lstat(out_json).st_mode), 0o644)
            checked = uv.verify_update(out_json.read_bytes(), "windows-x86_64", art.read_bytes(), "22.9.0", bld.load_public_pem(pub_pem))
            self.assertEqual(checked["status"], "UPDATE_VERIFIED")
            inside_key = ws / "inside.key"
            inside_key.write_bytes(pem)
            os.chmod(inside_key, 0o600)
            with self.assertRaisesRegex(bld.UpdaterManifestBuildError, "KEY_FILE_INSIDE_WORKSPACE"):
                bld.build_signed_updater_manifest(
                    version="23.0.0", pub_date="2026-11-01T00:00:00Z", notes="", artifacts={"windows-x86_64": (art, url)},
                    workspace_root=ws, key_file=inside_key,
                )
            alias = Path(str(inside_key).swapcase())
            if os.path.isdir(alias.parent):
                self.assertTrue(bld._inside_workspace(ws, alias))
            with mock.patch("os.path.realpath", side_effect=str), mock.patch("os.path.normcase", side_effect=ntpath.normcase), mock.patch.object(os, "sep", "\\"):
                self.assertTrue(bld._inside_workspace(Path(r"C:\CompliAhead\Repo"), Path(r"c:\compliahead\repo\keys\rel.key")))

    def test_fs_atomic_writer_guardian_keystore_and_zk_pem_without_fchmod(self) -> None:
        with tempfile.TemporaryDirectory(prefix="track_a_nofchmod_") as tmp_s:
            tmp = Path(tmp_s)
            key_pair = generate_p256_ephemeral_keypair()
            with _without_os_attrs("fchmod"):
                self.assertFalse(hasattr(os, "fchmod"))
                target = tmp / "atomic.txt"
                write_regular_file_atomic(target, "deterministic", root_boundary=tmp)
                if sys.platform != "win32": self.assertEqual((target.read_text(encoding="utf-8"), stat.S_IMODE(os.lstat(target).st_mode)), ("deterministic", 0o600))
                pem_path = tmp / "ephem.pem"
                _write_pem_0600(pem_path, b"test")
                self.assertTrue(pem_path.is_file())
                store = GuardianKeyStore(tmp / "guardians.json")
                store.enroll_guardian("cred-w32", key_pair.public_key_pem, "YubiKey", initial_sign_count=1)
                self.assertEqual(store.verify_and_advance_sign_count("cred-w32", 2), (True, 1))
                self.assertEqual(store.verify_and_advance_sign_count("cred-w32", 2), (False, 2))


@unittest.skipUnless(Path(OPENSSL).is_file(), "openssl required")
class TestZeroResidueUmaskAndProtectedWiring(unittest.TestCase):
    def test_zk_crypto_and_cose_spki_leave_zero_nomos42_data_in_repo_root(self) -> None:
        had_before = (ROOT / ".nomos42_data").exists()
        kp1, kp2 = generate_p256_ephemeral_keypair(), generate_p256_ephemeral_keypair()
        shared_12 = derive_p256_ecdh_shared_key(kp1.private_key_pem, kp2.public_key_pem, "sess-track-a")
        shared_21 = derive_p256_ecdh_shared_key(kp2.private_key_pem, kp1.public_key_pem, "sess-track-a")
        self.assertEqual(shared_12, shared_21)
        msg = b"cose-spki-zero-residue-probe"
        sig_hex = sign_with_pem(Path(tempfile.gettempdir()), kp1.private_key_pem.encode("utf-8"), msg)
        r_hex, s_hex = sig_hex.split(":")
        p1363 = bytes.fromhex(r_hex.zfill(64) + s_hex.zfill(64))
        self.assertTrue(len(raw_p1363_to_der_signature(p1363)) >= 8)
        self.assertTrue(verify_ecdsa_p256_sha256_openssl(kp1.public_key_pem, msg, p1363))
        if not had_before:
            self.assertFalse((ROOT / ".nomos42_data").exists(), "clean_subproc_env() leaked .nomos42_data into ROOT")

    def test_oracle_runner_import_preserves_caller_umask(self) -> None:
        code = (
            "import os, sys; os.umask(0o022); sys.path.insert(0, sys.argv[1]); "
            "import standards.acceptance_oracles.oracle_runner as r; "
            "print(oct(os.umask(0o022)), r.inferred_anger_or_yelling)"
        )
        proc = subprocess.run([PY, "-I", "-B", "-c", code, str(ROOT)], capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual((proc.returncode, proc.stdout.strip()), (0, "0o22 False"), proc.stderr)

    def test_apply_protected_wiring_preserves_win32_locks_and_seals_cleanly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="track_a_wiring_") as tmp_s:
            ws = Path(tmp_s) / "ws"
            for sub in ("engine", "scripts/hooks", ".agents/plugins/nomos42/skills/ai-governance-architect", ".claude/skills/ai-governance-architect", "governance"):
                (ws / sub).mkdir(parents=True, exist_ok=True)
            for name in ("__init__.py", "p256_verify.py", "policy_gate.py", "stepup_review.py"):
                shutil.copy2(ROOT / "engine" / name, ws / "engine" / name)
            shutil.copy2(ROOT / "governance" / "CORE-VALUES-MASTER.md", ws / "governance" / "CORE-VALUES-MASTER.md")
            il_win32 = render_win32_safe_integrity_ledger((ROOT / "patches/staged/integrity_ledger_v23.py").read_text(encoding="utf-8"))
            nomos_win32 = transform_nomos_win32_tty((ROOT / "patches/staged/nomos_v23.py").read_text(encoding="utf-8"))
            (ws / "engine/integrity_ledger.py").write_text(il_win32, encoding="utf-8")
            (ws / "nomos").write_text(nomos_win32, encoding="utf-8")

            res = wiring.apply_protected_wiring(ws)
            self.assertEqual(res["status"], "WIRING_APPLIED_AND_SEALED")
            self.assertIn(IL_WIN32_MARKER, (ws / "engine/integrity_ledger.py").read_text(encoding="utf-8"))
            self.assertIn(TTY_WIN32_MARKER, (ws / "nomos").read_text(encoding="utf-8"))
            fim = PersistentWormLedgerFIM(ws)
            self.assertEqual(fim.verify_and_self_heal(auto_restore=False), [])

            with mock.patch.object(sys, "platform", "win32"):
                self.assertIn(IL_WIN32_MARKER.encode("utf-8"), wiring._render_wiring_payload("integrity_ledger_v23.py", "engine/integrity_ledger.py", None))
                self.assertIn(TTY_WIN32_MARKER.encode("utf-8"), wiring._render_wiring_payload("nomos_v23.py", "nomos", None))


class TestTauriContractsDiscoveryAndHygiene(unittest.TestCase):
    def test_tauri_rust_bundle_candidates_windows_python_and_caps(self) -> None:
        tauri_src = ROOT / "apps/desktop_shell/src-tauri/src"
        rust_caps = {"main.rs": 320, "shell_process.rs": 340, "workspace_paths.rs": 150, "shell_guards.rs": 350}
        for name, cap in rust_caps.items():
            txt = (tauri_src / name).read_text(encoding="utf-8")
            self.assertLessEqual(len(txt.splitlines()), cap, name)
        main_rs = (tauri_src / "main.rs").read_text(encoding="utf-8")
        proc_rs = (tauri_src / "shell_process.rs").read_text(encoding="utf-8")
        ws_rs = (tauri_src / "workspace_paths.rs").read_text(encoding="utf-8")
        self.assertIn('const STUDIO_ORIGIN: &str = "http://localhost:8430";', main_rs)
        self.assertIn('r.join("compliahead_runtime")', main_rs)
        for needle in ('pair(c.join("lib").join("CompliAhead Studio"))', 'exe_dir.join("compliahead_runtime")', 'pair(exe_dir.join("resources"))',
                       'pair(PathBuf::from("/usr/lib/compliahead-studio"))', "pub(crate) fn windows_python_candidates(", r'r"C:\{v}\python.exe"'):
            self.assertIn(needle, proc_rs)
        self.assertIn('parts.iter().any(|p| p == "compliahead_runtime")', ws_rs)
        self.assertFalse((ROOT / "apps/desktop_shell/src-tauri/target").exists())

    def test_wave3_lane1_discovers_cleanly_under_top_level_dir_flag(self) -> None:
        code = (
            "import unittest, sys; loader = unittest.defaultTestLoader; "
            "suite = loader.discover('tests', pattern='test_v1_wave3_lane1_*.py', top_level_dir='.'); "
            "errs = [t.id() for g in suite for cls in g for t in cls if '_FailedTest' in type(t).__name__]; "
            "print(suite.countTestCases(), len(errs)); sys.exit(1 if errs or suite.countTestCases() < 12 else 0)"
        )
        proc = subprocess.run([PY, "-I", "-B", "-c", code], cwd=str(ROOT), capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_track_a_python_modules_hygiene_and_loc_caps(self) -> None:
        banned = re.compile(r"BEGIN (?:EC |RSA |ENCRYPTED |OPENSSH )?PRIVAT[E] KEY|\bkil[l]_switch\b|\bmaste[r]_slave\b|\babor[t]_child\b|\bnuk[e]_database\b", re.I)
        for rel, cap in TRACK_A_CAPS.items():
            fp = ROOT / rel
            st = os.lstat(fp)
            text = fp.read_text(encoding="utf-8")
            with self.subTest(rel=rel):
                self.assertTrue(stat.S_ISREG(st.st_mode) and st.st_nlink == 1)
                self.assertLessEqual(len(text.splitlines()), cap)
                if rel != "tests/test_v1_wave3_lane1_ceremony_pki_and_win32.py":
                    self.assertIn("inferred_anger_or_yelling: bool = False", text)
                self.assertIsNone(re.search(r"\bos\.O_" + r"NOFOLLOW\b", text))
                self.assertIsNone(banned.search(text))
                ast.parse(text)


if __name__ == "__main__":
    unittest.main()
