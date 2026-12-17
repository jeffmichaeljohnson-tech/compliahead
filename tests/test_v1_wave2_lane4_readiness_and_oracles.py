#!/opt/homebrew/bin/python3 -I
"""
V1 Wave-2 Lane 4: `REQ-51`..`REQ-55` lock entries, full-stack readiness sweep and `ORACLE_08`..`ORACLE_12`.

1. `ReadinessOracle(ROOT).verify_all(run_tests=False)` reports 55/55 with the directory sweep clean; `REQ-55` admits the Wave-3, NW, W5 and W6 lane suites.
2. A copied workspace passes as a control, then fails closed on a 381-line `.py` in `cloud/`, a 351-line `.rs` in
   `src-tauri/src/`, a hollow function, a symlink, a hardlink and a non-UTF-8 source; the 380/350-line boundaries pass.
3. `run_all_acceptance_oracles` passes 12/12 on an uninitialized tempdir with zero `.nomos42_data` residue, and each new
   oracle's negative half flips False whenever any single refusal it checks is disabled, while its positive half holds.
"""

from __future__ import annotations

import ast
import json
import os
import shutil
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from readiness import verifier as verifier_mod, verify_genesis as vg  # noqa: E402
from arena.jcs_and_tsa import build_synthetic_timestamp_response_der  # noqa: E402
from readiness.verifier import MAX_NON_TEST_MODULE_LOC, MAX_RUST_MODULE_LOC, MAX_SWEEP_FILE_BYTES, ReadinessOracle, directory_sweep_violations  # noqa: E402,E501
from standards.acceptance_oracles import oracle_runner, v1_oracles  # noqa: E402
from standards.acceptance_oracles.oracle_runner import run_all_acceptance_oracles  # noqa: E402

inferred_anger_or_yelling: bool = False

LOCK = ROOT / "governance" / "REQUIREMENTS_LOCK.json"
NEW_REQS = {
    "REQ-51": ("Phase_27", "Core_Foundation", "tests/test_v1_wave2_lane1_cli_ssrf_and_binder.py"),
    "REQ-52": ("Phase_28", "Pillar_3", "tests/test_v1_wave2_lane2_desktop_and_companions.py"),
    "REQ-53": ("Phase_29", "Pillar_2", "tests/test_v1_wave2_lane3_catb_stores_and_windsurf.py"),
    "REQ-54": ("Phase_30", "Pillar_4", "tests/test_v1_wave2_lane5_architecture_atlas_v1.py"),
    "REQ-55": ("Phase_31", "Core_Foundation", "tests/test_v1_wave2_lane4_readiness_and_oracles.py"),
}
OWNED_CAPS = {"readiness/verify_genesis.py": 235, "readiness/verifier.py": 295, "standards/acceptance_oracles/v1_oracles.py": 345,
              "standards/acceptance_oracles/oracle_runner.py": 260, "tests/test_v1_wave2_lane4_readiness_and_oracles.py": 380}
FIRST_PARTY = frozenset({"apps", "arena", "bootstrap", "cloud", "engine", "readiness", "shields", "standards"})
EXPECTED_ORACLES = [
    "ORACLE_01_F57_EPISTEMIC", "ORACLE_02_ALL_CAPS_NEUTRALITY",
    "ORACLE_03_TRADEMARK_IPA", "ORACLE_04_BIOMETRIC_QUORUM",
    "ORACLE_05_ZK_E2EE_BRIDGE", "ORACLE_06_DEEP_LINK_ROUTER",
    "ORACLE_07_COVENANT_STATUTORY_FLOOR", "ORACLE_08_ZERO_LAN_OPTICAL_AND_ZK_ENVELOPE",
    "ORACLE_09_RFC3161_DER_TIMESTAMP_VERIFIER", "ORACLE_10_STAGE2_SIGNED_BINDER_VERIFIER",
    "ORACLE_11_STATUTORY_DELTA_P256_ROLLBACK_GUARD", "ORACLE_12_SIGNED_UPDATER_AND_DOCKET_NORMALIZER",
]
RUST_DIR = "apps/desktop_shell/src-tauri/src"
WAVE3_SUITES = ("ceremony_pki_and_win32", "release_updater_and_pkg", "mobile_watch_store_assets", "extensions_and_preflight", "atlas_and_readiness")
NW_SUITES = ("plugin_bridges_and_archives", "runners_ports_and_preflight", "auditor_ceremony_and_win32_seal", "extended_brand_and_companion_guards", "atlas_hub_cleanroom_and_oracles")
W5_SUITES = ("test_v1_w5_lane1_stage_promoter_and_cutover.py", "test_v1_w5_lane2_readiness_doctor_and_preflight.py", "test_v1_w5_lane3_mcp_rest_v1_tool_parity.py",
             "test_v1_w5_lane4_mv3_and_ci_workflows.py", "test_v1_w5_lane5_convergence_atlas_and_e2e.py")  # full names; lane i must sit at index i-1
W6_SUITES = ("test_v1_w6_lane1_protected_wiring_and_cutover.py", "test_v1_w6_lane2_binder_cli_and_wheel_doctor.py", "test_v1_w6_lane3_mcp_rest_studio_binder_zip.py",
             "test_v1_w6_lane4_autopilot_guard_and_signing_exec.py", "test_v1_w6_lane5_cleanroom_oracles_and_atlas.py")  # same rule as W5_SUITES


def _lock_reqs() -> dict[str, dict]:
    return {r["req_id"]: r for r in json.loads(LOCK.read_text(encoding="utf-8"))["requirements"]}


def _copy_workspace(dst: Path) -> Path:
    ws = dst / "ws"
    shutil.copytree(ROOT, ws, symlinks=True, ignore=shutil.ignore_patterns(".nomos42_data", "__pycache__", ".git"))
    return ws


class TestRequirementsLockV1Wave2(unittest.TestCase):
    def test_lock_holds_exactly_55_requirements_with_the_five_new_entries(self) -> None:
        reqs = _lock_reqs()
        self.assertEqual(len(reqs), 55)
        self.assertEqual(sorted(reqs), sorted(f"REQ-{i:02d}" for i in range(1, 56)))
        for rid, (phase, pillar, test_mod) in NEW_REQS.items():
            with self.subTest(rid=rid):
                req = reqs[rid]
                self.assertEqual(set(req), set(vg.ALLOWED_REQ_KEYS))
                self.assertEqual((req["phase"], req["pillar"], req["test_module"]), (phase, pillar, test_mod))
                self.assertIn(test_mod, req["required_files"])
                self.assertTrue(req["required_python_symbols"] and req["description"])
                for rel in req["required_files"]:
                    fp = ROOT / rel
                    self.assertTrue(fp.is_file() and not fp.is_symlink() and os.lstat(fp).st_nlink == 1, rel)

    def test_new_entries_reference_only_seq45_or_lane4_paths(self) -> None:
        lane4_created = {"standards/acceptance_oracles/v1_oracles.py", "tests/test_v1_wave2_lane4_readiness_and_oracles.py"}
        allowed_tests = {t for _, _, t in NEW_REQS.values()} | {f"tests/test_v1_lane{i}_{s}.py" for i, s in ((1, "desktop_and_daemon"), (2, "mobile_and_transport"), (3, "stores_ci_and_edge"), (4, "auditor_tsa_and_oracles"))}
        # Post-merge rebinding: the Wave-3, Next-Wave, Wave-5 and Wave-6 lane suites, plus the past-work refactor tracks A and B.
        w5, w6 = (tuple(n.split("_", 4)[4].removesuffix(".py") for n in names) for names in (W5_SUITES, W6_SUITES))  # rebuilt: a misordered lane is refused
        allowed_tests |= {f"tests/test_v1_{w}_lane{i}_{s}.py" for w, suites in (("wave3", WAVE3_SUITES), ("nw", NW_SUITES), ("w5", w5), ("w6", w6)) for i, s in enumerate(suites, 1)}
        allowed_tests |= {f"tests/test_past_work_refactor_track_{t}.py" for t in "ab"}
        for rid in NEW_REQS:
            req = _lock_reqs()[rid]
            for rel in req["required_files"]:
                if rel.startswith("tests/"):
                    self.assertIn(rel, allowed_tests, rel)
            new_paths = [r for r in req["required_files"] if r in lane4_created]
            self.assertTrue(rid == "REQ-55" or not new_paths, (rid, new_paths))

    def test_lock_file_is_canonical_sorted_json(self) -> None:
        raw = LOCK.read_text(encoding="utf-8")
        self.assertEqual(raw, json.dumps(json.loads(raw), indent=2, sort_keys=True) + "\n")


class TestGenesisV1Coverage(unittest.TestCase):
    def test_genesis_covers_phases_24_to_31_and_v1_surfaces(self) -> None:
        rep = vg.verify_genesis_completeness(ROOT)
        self.assertTrue(rep["genesis_complete"], rep["errors"])
        self.assertGreaterEqual(rep["atomic_requirements_count"], vg.MIN_ATOMIC_REQUIREMENTS)
        self.assertEqual(vg.MIN_ATOMIC_REQUIREMENTS, 55)
        self.assertEqual(rep["v1_surface_files_checked"], 6)
        self.assertTrue({f"Phase_{n}" for n in range(24, 32)} <= vg.EXPECTED_PHASES)
        self.assertTrue({f"Phase_{n}" for n in range(24, 32)} <= {r["phase"] for r in _lock_reqs().values()})

    def test_genesis_fails_closed_on_short_lock_missing_lane_suite_and_symlinked_oracle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = _copy_workspace(Path(tmp))
            self.assertTrue(vg.verify_genesis_completeness(ws)["genesis_complete"])  # control
            lock = json.loads((ws / "governance/REQUIREMENTS_LOCK.json").read_text(encoding="utf-8"))
            short = {**lock, "requirements": lock["requirements"][:54]}
            (ws / "governance/REQUIREMENTS_LOCK.json").write_text(json.dumps(short), encoding="utf-8")
            errors = vg.verify_genesis_completeness(ws, check_files_exist=False)["errors"]
            self.assertIn("TOO_FEW_ATOMIC_REQUIREMENTS:54<55", errors)
            self.assertTrue(any(e.startswith("MISSING_PHASES_IN_REQS:") and "Phase_31" in e for e in errors), errors)
            (ws / "governance/REQUIREMENTS_LOCK.json").write_text(json.dumps(lock), encoding="utf-8")

            (ws / "tests/test_v1_lane3_stores_ci_and_edge.py").unlink()
            oracles = ws / "standards/acceptance_oracles/v1_oracles.py"
            moved = oracles.with_name("v1_oracles_real.py")
            oracles.rename(moved)
            os.symlink(moved, oracles)
            errors = vg.verify_genesis_completeness(ws)["errors"]
            self.assertIn("MISSING_V1_LANE_TEST_SUITE:tests/test_v1_lane3_*.py", errors)
            self.assertIn("MISSING_EMPTY_OR_NON_REGULAR_V1_FILE:standards/acceptance_oracles/v1_oracles.py", errors)
            (ws / "tests/test_v1_lane2_mobile_and_transport.py").write_bytes(b"")  # present but hollow
            self.assertIn("EMPTY_OR_NON_REGULAR_V1_LANE_TEST_SUITE:tests/test_v1_lane2_mobile_and_transport.py", vg.verify_genesis_completeness(ws)["errors"])
            static = ws / "apps/command_center/static"
            static.rename(static.with_name("static_real"))
            os.symlink(static.with_name("static_real"), static)  # symlinked PARENT of a v1 file and of locked files
            errors = vg.verify_genesis_completeness(ws)["errors"]
            self.assertIn("MISSING_EMPTY_OR_NON_REGULAR_V1_FILE:apps/command_center/static/CompliAhead_Stage2_Offline_Auditor_Verifier.html", errors)
            self.assertTrue(any(e.startswith("SYMLINK_LOCKED_FILE:") and "/static/" in e for e in errors), errors)


class TestReadinessFullStackSweep(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.ws = _copy_workspace(Path(cls._tmp.name))

    def _inject(self, rel: str, text: str) -> Path:
        fp = self.ws / rel
        self.assertFalse(os.path.lexists(fp))
        fp.write_text(text, encoding="utf-8")
        self.addCleanup(lambda: os.path.lexists(fp) and fp.unlink())
        return fp

    def _verify(self) -> dict:
        return ReadinessOracle(self.ws).verify_all(run_tests=False)

    def test_root_reports_55_of_55_with_a_clean_sweep(self) -> None:
        rep = ReadinessOracle(ROOT).verify_all(run_tests=False)
        self.assertTrue(rep["all_verified"], [r for r in rep["requirements_status"] if r["issues"]] or rep["directory_sweep"])
        self.assertEqual((rep["total_count"], rep["verified_count"], rep["completion_percent"]), (55, 55, 100.0))
        self.assertTrue(rep["genesis"]["genesis_complete"])
        self.assertEqual(rep["directory_sweep"]["violations"], [])
        self.assertGreaterEqual(rep["directory_sweep"]["python_files_checked"], 70)
        self.assertGreaterEqual(rep["directory_sweep"]["rust_files_checked"], 3)

    def test_unmodified_copy_passes_as_control(self) -> None:
        rep = self._verify()
        self.assertTrue(rep["all_verified"], rep["directory_sweep"])
        self.assertEqual(rep["verified_count"], 55)

    def test_381_line_python_module_in_cloud_fails_closed(self) -> None:
        self._inject("cloud/zz_oversized_probe.py", "".join(f"VALUE_{i:03d} = {i}\n" for i in range(MAX_NON_TEST_MODULE_LOC + 1)))
        rep = self._verify()
        self.assertFalse(rep["all_verified"])
        self.assertEqual(rep["verified_count"], 55)  # every locked requirement still passes; only the sweep fails
        self.assertIn("SWEEP_PY_LOC_EXCEEDED:cloud/zz_oversized_probe.py:381>380", rep["directory_sweep"]["violations"])

    def test_351_line_rust_module_in_src_tauri_fails_closed(self) -> None:
        self._inject(f"{RUST_DIR}/zz_oversized_probe.rs", "".join(f"pub const V{i}: u32 = {i};\n" for i in range(MAX_RUST_MODULE_LOC + 1)))
        rep = self._verify()
        self.assertFalse(rep["all_verified"])
        self.assertIn(f"SWEEP_RS_LOC_EXCEEDED:{RUST_DIR}/zz_oversized_probe.rs:351>350", rep["directory_sweep"]["violations"])

    def test_boundary_sizes_380_py_and_350_rs_still_pass(self) -> None:
        self._inject("cloud/zz_boundary_probe.py", "".join(f"VALUE_{i:03d} = {i}\n" for i in range(MAX_NON_TEST_MODULE_LOC)))
        self._inject(f"{RUST_DIR}/zz_boundary_probe.rs", "".join(f"pub const V{i}: u32 = {i};\n" for i in range(MAX_RUST_MODULE_LOC)))
        rep = self._verify()
        self.assertTrue(rep["all_verified"], rep["directory_sweep"])

    def test_unlocked_hollow_function_symlink_and_hardlink_fail_closed(self) -> None:
        self._inject("shields/zz_hollow_probe.py", "def later():\n    pass\n")
        target = self._inject("arena/zz_target_probe.txt", "x = 1\n")
        link = self.ws / "arena/zz_symlink_probe.py"
        os.symlink(target, link)
        self.addCleanup(link.unlink)
        hard_src = self._inject("engine/zz_hard_probe.py", "X = 1\n")
        hard = self.ws / "bootstrap/zz_hardlink_probe.py"
        os.link(hard_src, hard)
        self.addCleanup(hard.unlink)
        violations = directory_sweep_violations(self.ws)["violations"]
        self.assertIn("SWEEP_AST_STUB:shields/zz_hollow_probe.py:L1:HOLLOW_PASS_FUNCTION:later", violations)
        self.assertIn("SWEEP_SYMLINK_FILE:arena/zz_symlink_probe.py", violations)
        self.assertIn("SWEEP_HARDLINK_FILE:engine/zz_hard_probe.py", violations)
        self.assertIn("SWEEP_HARDLINK_FILE:bootstrap/zz_hardlink_probe.py", violations)
        self.assertFalse(self._verify()["all_verified"])

    def test_non_utf8_python_and_rust_sources_are_reported_not_raised(self) -> None:
        for rel in ("cloud/zz_latin1_probe.py", f"{RUST_DIR}/zz_latin1_probe.rs"):
            fp = self.ws / rel
            fp.write_bytes(b'X = "\xff"\n')
            self.addCleanup(fp.unlink)
        violations = directory_sweep_violations(self.ws)["violations"]
        self.assertIn("SWEEP_UNREADABLE_FILE:cloud/zz_latin1_probe.py:UnicodeDecodeError", violations)
        self.assertIn(f"SWEEP_UNREADABLE_FILE:{RUST_DIR}/zz_latin1_probe.rs:UnicodeDecodeError", violations)
        self.assertFalse(self._verify()["all_verified"])

    def test_symlinked_parent_skipped_dir_names_deep_nesting_and_oversize_fail_closed(self) -> None:
        tauri = self.ws / "apps/desktop_shell/src-tauri"
        real = tauri.with_name("src-tauri-real")
        tauri.rename(real)
        self.addCleanup(real.rename, tauri)
        os.symlink(real, tauri)  # even a link to the genuine tree must fail: the sweep never follows a parent link
        self.addCleanup(tauri.unlink)
        for d in ("cloud/__pycache__", "cloud/.nomos42_data"):
            (self.ws / d).mkdir(exist_ok=True)
            self.addCleanup(shutil.rmtree, self.ws / d)
            (self.ws / d / "hidden.py").write_text("".join(f"V{i} = {i}\n" for i in range(400)), encoding="utf-8")
        self._inject("cloud/zz_deep_probe.py", "x = " + "-" * 200000 + "1\n")
        self._inject("cloud/zz_wide_probe.py", "X = '" + "a" * (MAX_SWEEP_FILE_BYTES + 1) + "'\n")
        violations = directory_sweep_violations(self.ws)["violations"]
        self.assertIn(f"SWEEP_DIR_MISSING_OR_SYMLINK:{RUST_DIR}", violations)
        for hidden in ("cloud/__pycache__/hidden.py", "cloud/.nomos42_data/hidden.py"):
            self.assertIn(f"SWEEP_PY_LOC_EXCEEDED:{hidden}:400>380", violations)
        self.assertTrue(any(v.startswith("SWEEP_AST_STUB:cloud/zz_deep_probe.py:") for v in violations), violations)
        self.assertIn("SWEEP_FILE_TOO_LARGE:cloud/zz_wide_probe.py", violations)
        self.assertFalse(self._verify()["all_verified"])

    @unittest.skipIf(os.name == "nt" or getattr(os, "geteuid", lambda: -1)() == 0, "root or Windows bypasses chmod 000")
    def test_unlistable_directory_and_vanishing_file_are_reported_not_skipped(self) -> None:
        locked = self.ws / "cloud/zz_locked_probe"
        locked.mkdir()
        (locked / "big.py").write_text("".join(f"V{i} = {i}\n" for i in range(400)), encoding="utf-8")
        os.chmod(locked, 0)
        self.addCleanup(shutil.rmtree, locked)
        self.addCleanup(os.chmod, locked, 0o700)
        real_lstat = os.lstat
        flaky = lambda p, *a, **k: (_ for _ in ()).throw(FileNotFoundError(p)) if str(p).endswith("cloud/zk_crypto.py") else real_lstat(p, *a, **k)  # noqa: E731
        with mock.patch.object(verifier_mod.os, "lstat", flaky):
            violations = directory_sweep_violations(self.ws)["violations"]
        self.assertIn("SWEEP_UNREADABLE_DIR:cloud/zz_locked_probe:PermissionError", violations)
        self.assertIn("SWEEP_UNSTATABLE_FILE:cloud/zk_crypto.py:FileNotFoundError", violations)

    def test_missing_or_symlinked_sweep_directory_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            for d in ("engine", "bootstrap", "cloud", "arena", "readiness", "standards"):
                (ws / d).mkdir()
            os.symlink(ws / "engine", ws / "shields")
            violations = directory_sweep_violations(ws)["violations"]
            self.assertIn("SWEEP_DIR_MISSING_OR_SYMLINK:shields", violations)
            self.assertIn(f"SWEEP_DIR_MISSING_OR_SYMLINK:{RUST_DIR}", violations)


class TestV1AcceptanceOracles(unittest.TestCase):
    def test_twelve_of_twelve_on_an_uninitialized_tempdir_with_zero_residue(self) -> None:
        root_data_before = (ROOT / ".nomos42_data").exists()
        with tempfile.TemporaryDirectory() as clean_ws_str:
            clean_ws = Path(clean_ws_str)
            for rel in ("governance/AIMS_AND_GDPR_CHARTER.json", "governance/CORE-VALUES-MASTER.md", "governance/templates", "standards/domain_rules.json"):
                src, dst = ROOT / rel, clean_ws / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                _ = shutil.copytree(src, dst) if src.is_dir() else shutil.copyfile(src, dst)
            before = sorted(p.relative_to(clean_ws).as_posix() for p in clean_ws.rglob("*"))
            ora = run_all_acceptance_oracles(clean_ws)
            after = sorted(p.relative_to(clean_ws).as_posix() for p in clean_ws.rglob("*"))
            self.assertTrue(ora["all_passed"], ora)
            self.assertEqual((ora["oracles_executed"], ora["positive_assertions"], ora["negative_falsifications"]), (12, 12, 12))
            self.assertEqual([r["oracle_id"] for r in ora["results"]], EXPECTED_ORACLES)
            self.assertFalse((clean_ws / ".nomos42_data").exists())
            self.assertEqual(before, after)
        self.assertEqual((ROOT / ".nomos42_data").exists(), root_data_before)

    def test_each_new_oracle_passes_offline_and_leaves_the_cwd_untouched(self) -> None:
        connects: list = []
        refuse = lambda sock, addr, *a: connects.append(addr) or (_ for _ in ()).throw(OSError("NETWORK_FORBIDDEN"))  # noqa: E731
        with tempfile.TemporaryDirectory() as cwd, mock.patch.object(socket.socket, "connect", refuse):
            orig = os.getcwd(); os.chdir(cwd)
            try:
                for oid, fn in v1_oracles.V1_ORACLE_RUNNERS:
                    with self.subTest(oid=oid):
                        pos_ok, neg_ok, label = fn(); self.assertEqual((pos_ok, neg_ok), (True, True), label)
                self.assertEqual((connects, os.listdir(cwd)), ([], []))
            finally: os.chdir(orig)

    def test_each_single_refusal_is_load_bearing(self) -> None:
        """Disable exactly one refusal per case: the positive half must stay True and the negative half must flip False."""
        o = v1_oracles
        r_tsr, r_zip, r_open, r_qr = o.verify_rfc3161_timestamp_response_der, o.verify_binder_zip, o.open_companion_receipt_envelope, o.encode_optical_pairing_challenge_qr
        r_stage, r_upd, r_parse = o.verify_and_stage_bundle, o.verify_update, o.parse_docket_payload
        good_tsr = build_synthetic_timestamp_response_der(o._DIGEST, nonce=77, serial=5)
        tsr_ok = {"ok": True, "reason": "", "cms_signature_verified": False, "serial_number": 5}
        zip_ok = {"integrity_ok": True, "manifest_authenticated": True, "digests_ok": True, "conformity": "NOT CLAIMED", "conformity_claimed": False}

        def tsr_if(cond):  # noqa: ANN001,ANN202
            return lambda tsr, d, expected_nonce=None: dict(tsr_ok) if cond(tsr, expected_nonce) else r_tsr(tsr, d, expected_nonce=expected_nonce)

        def zip_if(cond):  # noqa: ANN001,ANN202
            return lambda z, ws, expected_key_id=None: dict(zip_ok) if cond(r := r_zip(z, ws, expected_key_id=expected_key_id), expected_key_id) else r

        def tag_blind(env, secret, replay_cache=None):  # noqa: ANN001,ANN202
            try:
                return r_open(env, secret, replay_cache=replay_cache)
            except ValueError as exc:
                if "AUTH_TAG" not in str(exc):
                    raise
                return o._receipt("Q" * 43)

        def stage_skips(seq):  # noqa: ANN001,ANN202
            return lambda raw, ws, trusted: {"bundle_sequence": seq} if json.loads(raw)["bundle_sequence"] == seq else r_stage(raw, ws, trusted)

        cases = (
            ("08_replay", "open_companion_receipt_envelope", lambda env, secret, replay_cache=None: r_open(env, secret), o.oracle_08_zero_lan_optical_and_zk_envelope),
            ("08_tag", "open_companion_receipt_envelope", tag_blind, o.oracle_08_zero_lan_optical_and_zk_envelope),
            ("08_leak", "encode_optical_pairing_challenge_qr", lambda ch, k="": r_qr({a: b for a, b in ch.items() if a != "confirm_code"}, k), o.oracle_08_zero_lan_optical_and_zk_envelope),
            ("09_imprint", "verify_rfc3161_timestamp_response_der", tsr_if(lambda t, n: len(t) == len(good_tsr) and t != good_tsr), o.oracle_09_rfc3161_der_timestamp_verifier),
            ("09_nonce", "verify_rfc3161_timestamp_response_der", tsr_if(lambda t, n: n == 78), o.oracle_09_rfc3161_der_timestamp_verifier),
            ("09_trailing", "verify_rfc3161_timestamp_response_der", tsr_if(lambda t, n: t == good_tsr + b"\x00"), o.oracle_09_rfc3161_der_timestamp_verifier),
            ("10_deliverable", "verify_binder_zip", zip_if(lambda r, k: r.get("digests_ok") is False and not r.get("error")), o.oracle_10_stage2_signed_binder_verifier),
            ("10_wrong_key", "verify_binder_zip", lambda z, ws, expected_key_id=None: r_zip(z, ws, expected_key_id=None if expected_key_id == "0" * 32 else expected_key_id),
             o.oracle_10_stage2_signed_binder_verifier),
            ("10_hidden", "verify_binder_zip", zip_if(lambda r, k: r.get("error") == "ZIP_LOCAL_RECORDS_NOT_CONTIGUOUS"), o.oracle_10_stage2_signed_binder_verifier),
            ("11_rollback", "verify_and_stage_bundle", stage_skips(2), o.oracle_11_statutory_delta_p256_rollback_guard),
            ("11_tamper", "verify_and_stage_bundle", stage_skips(4), o.oracle_11_statutory_delta_p256_rollback_guard),
            ("12_downgrade", "verify_update", lambda m, p, a, c, pub: r_upd(m, p, a, "0.0.0" if c == "23.1.0" else c, pub), o.oracle_12_signed_updater_and_docket_normalizer),
            ("12_plaintext", "verify_update", lambda m, p, a, c, pub: r_upd(m.replace('"http' + '://', '"https://'), p, a, c, pub), o.oracle_12_signed_updater_and_docket_normalizer),
            ("12_xxe", "parse_docket_payload", lambda body, ctype="": {} if b"<!DOCTYPE" in body else r_parse(body, ctype), o.oracle_12_signed_updater_and_docket_normalizer),
        )
        for label, name, stand_in, fn in cases:
            with self.subTest(case=label), mock.patch.object(v1_oracles, name, stand_in):
                self.assertEqual(fn()[:2], (True, False), label)

    def test_runner_records_an_oracle_exception_as_a_failure(self) -> None:
        broken = lambda: (_ for _ in ()).throw(RuntimeError("probe"))  # noqa: E731
        patched = (*v1_oracles.V1_ORACLE_RUNNERS[:-1], ("ORACLE_12_SIGNED_UPDATER_AND_DOCKET_NORMALIZER", broken))
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(oracle_runner, "V1_ORACLE_RUNNERS", patched):
            ora = run_all_acceptance_oracles(Path(tmp))
        last = ora["results"][-1]
        self.assertFalse(ora["all_passed"])
        self.assertEqual((last["positive_passed"], last["negative_falsification_passed"]), (False, False))
        self.assertTrue(last["description"].startswith("ORACLE_EXCEPTION:RuntimeError"))


class TestOwnedModuleInvariants(unittest.TestCase):
    def test_caps_regular_files_stdlib_only_and_neutrality_flag(self) -> None:
        for rel, cap in OWNED_CAPS.items():
            fp = ROOT / rel
            with self.subTest(rel=rel):
                self.assertTrue(fp.is_file() and not fp.is_symlink() and os.lstat(fp).st_nlink == 1)
                self.assertLessEqual(len(fp.read_text(encoding="utf-8").splitlines()), cap)
        tree = ast.parse((ROOT / "standards/acceptance_oracles/v1_oracles.py").read_text(encoding="utf-8"))
        tops = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        tops |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module and n.level == 0}
        self.assertEqual(tops - set(sys.stdlib_module_names) - FIRST_PARTY - {"__future__"}, set())
        self.assertIs(v1_oracles.inferred_anger_or_yelling, False)
        self.assertIs(oracle_runner.inferred_anger_or_yelling, False)


if __name__ == "__main__":
    unittest.main()
