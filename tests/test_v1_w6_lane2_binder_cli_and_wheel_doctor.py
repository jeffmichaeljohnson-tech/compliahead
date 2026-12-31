"""Wave-6 Lane T2 (`tests/test_v1_w6_lane2_binder_cli_and_wheel_doctor.py`).

1. `compliahead export-binder`: unsigned, P-256 signed (+ `verify-binder` round trip), `--synthetic-tsa`, guarded `--tsa-url`,
   and fail-closed refusals (wrong key, no key, network not enabled, symlink / directory / FIFO / `..` / WORM-protected output).
2. `compliahead status` on an unbootstrapped workspace: UNINITIALIZED JSON, exit 1, zero `.nomos42_data` residue.
3. `build_all_release_distributions(..., output_dir=ext)`: nothing written to the workspace, wheel modes 0o100755 / 0o100644,
   1980-01-01 timestamps, valid RECORD digests; `pyproject.toml` package completeness.
4. `category_b_readiness_doctor.py` run from an unpacked wheel (`compliahead_mcp/`, 0o755 bridges preserved).
"""

from __future__ import annotations

import argparse, base64, contextlib, csv, hashlib, io, json, os, shutil, stat, subprocess, sys, tarfile, tempfile, tomllib, unittest, zipfile  # noqa: E401
from pathlib import Path
from unittest import mock

ROOT, TESTS_DIR = Path(__file__).resolve().parents[1], Path(__file__).resolve().parent
sys.path[:0] = [p for p in (str(ROOT), str(TESTS_DIR)) if p not in sys.path]

from apps.autopilot.binder_templates import RFC3161_TOKEN_NAME  # noqa: E402
from apps.autopilot.binder_verifier import MANIFEST_NAME, verify_binder_zip  # noqa: E402
from arena.jcs_and_tsa import build_synthetic_timestamp_response_der, verify_rfc3161_timestamp_response_der  # noqa: E402
from bootstrap import cli_binder_export, cli_main  # noqa: E402
from bootstrap.authority_signer import generate_private_pem, public_point_from_pem  # noqa: E402
from bootstrap.cli_v1_commands import V1_SUBCOMMANDS  # noqa: E402
from bootstrap.cli_v1_helpers import tree_fingerprint  # noqa: E402
from engine import PINNED_SYSTEM_BINARIES  # noqa: E402
from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
from engine.ledger_verify import write_authority_pub  # noqa: E402
from engine.p256_verify import p256_key_id  # noqa: E402
from engine.policy_gate import CONFORMITY_BANNERS  # noqa: E402
from scripts import build_release_distributions as brd, category_b_readiness_doctor as doc  # noqa: E402

inferred_anger_or_yelling: bool = False
PY = "/opt/homebrew/bin/python3" if Path("/opt/homebrew/bin/python3").is_file() else sys.executable
OPENSSL = PINNED_SYSTEM_BINARIES["openssl"]
PIN = Path(".nomos42_data") / "anchors" / "fim_authority_pub.json"
TSA = "https://freetsa.org/tsr"
LANE_CAPS = {"bootstrap/cli_binder_export.py": 240, "bootstrap/cli_v1_commands.py": 380, "bootstrap/cli_v1_helpers.py": 240,
             "bootstrap/cli_core_commands.py": 240, "scripts/build_release_distributions.py": 340,
             "scripts/category_b_readiness_doctor.py": 340, "tests/test_v1_w6_lane2_binder_cli_and_wheel_doctor.py": 380}
UNINITIALIZED = {"active_write_lease": [], "alerts": ["WORKSPACE_NOT_BOOTSTRAPPED"], "conformity": CONFORMITY_BANNERS["shield"], "merkle_root": None,
                 "pending_stepup_tickets": 0, "profile": "shield", "seq_no": None, "status": "UNINITIALIZED"}


def _cli(ws: Path, *argv: str, env: dict[str, str] | None = None) -> tuple[int, dict, str]:
    """In-process CLI run with a clean signer environment; returns `(rc, parsed JSON, raw stdout)`."""
    buf = io.StringIO()
    base = {k: v for k, v in os.environ.items() if k != cli_binder_export.KEY_ENV}
    with mock.patch.dict(os.environ, {**base, "COMPLIAHEAD_ROOT": str(ws), **(env or {})}, clear=True), contextlib.redirect_stdout(buf):
        rc = cli_main.main(list(argv))
    return rc, json.loads(buf.getvalue()), buf.getvalue()


def _key(ws: Path, key_dir: Path, name: str) -> tuple[Path, dict[str, str]]:
    pem = generate_private_pem(ws)
    qx, qy = public_point_from_pem(ws, pem)
    path = key_dir / name
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as fh:
        fh.write(pem)
    return path, {"alg": "ES256", "qx": qx, "qy": qy, "key_id": p256_key_id(qx, qy), "store": "external"}


def _new_ws(parent: Path, name: str) -> Path:
    ws = parent / name
    ws.mkdir(mode=0o700)
    (ws / "README.md").write_text(f"# {name}\n", encoding="utf-8")
    PersistentWormLedgerFIM(ws).create_checkpoint()
    return ws


@unittest.skipUnless(Path(OPENSSL).is_file(), "openssl required")
class TestExportBinderCli(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = Path(os.path.realpath(tempfile.mkdtemp(prefix="w6_t2_binder_")))
        cls.addClassCleanup(shutil.rmtree, cls.tmp, True)
        cls.out = cls.tmp / "out"
        cls.out.mkdir(mode=0o700)
        cls.plain_ws, cls.signed_ws = _new_ws(cls.tmp, "plain_ws"), _new_ws(cls.tmp, "signed_ws")
        (keys := cls.tmp / "keys").mkdir(mode=0o700)
        cls.key_a, cls.pub_a = _key(cls.signed_ws, keys, "a.pem")
        cls.key_b, cls.pub_b = _key(cls.signed_ws, keys, "b.pem")
        write_authority_pub(cls.signed_ws / PIN, cls.pub_a)

    def _refused(self, ws: Path, want: str, *argv: str, env: dict[str, str] | None = None) -> None:
        before = sorted(os.listdir(self.out))
        rc, res, _raw = _cli(ws, "export-binder", *argv, env=env)
        self.assertEqual((rc, res["ok"], res["conformity"]), (2, False, "NOT CLAIMED"), res)
        self.assertTrue(res["refusal"].startswith(want), res["refusal"])
        self.assertEqual(sorted(os.listdir(self.out)), before)  # zero output file left behind

    def test_registration_order_keeps_readiness_doctor_last(self) -> None:
        names = list(V1_SUBCOMMANDS)
        self.assertEqual((names[-1], names.index("export-binder"), V1_SUBCOMMANDS["export-binder"]),
                         ("readiness-doctor", names.index("verify-binder") + 1, cli_binder_export.export_binder_handler))
        for rel, cap in LANE_CAPS.items():
            with self.subTest(rel=rel):
                self.assertLessEqual(len((ROOT / rel).read_text(encoding="utf-8").splitlines()), cap)
        for rel in ("bootstrap/cli_binder_export.py", "scripts/category_b_readiness_doctor.py", "scripts/build_release_distributions.py"):
            self.assertIn("inferred_anger_or_yelling: bool = False", (ROOT / rel).read_text(encoding="utf-8"))

    def test_unsigned_export_verifies_and_tampering_is_detected(self) -> None:
        target = self.out / "unsigned.zip"
        rc, res, raw = _cli(self.plain_ws, "export-binder", "--output", str(target))
        self.assertEqual((rc, res["ok"], res["signed"], res["verification_status"], res["conformity"], res["conformity_claimed"]),
                         (0, True, False, "UNSIGNED_INTEGRITY_ONLY", "NOT CLAIMED", False))
        self.assertEqual((res["rfc3161_timestamp"], res["rehearsal_synthetic_tsa"], res["network_used"]), ("NONE", False, False))
        self.assertEqual(raw, json.dumps(res, indent=2, sort_keys=True, ensure_ascii=True) + "\n")
        data = target.read_bytes()
        if sys.platform != "win32": self.assertEqual((res["sha256"], stat.S_IMODE(os.lstat(target).st_mode)), (hashlib.sha256(data).hexdigest(), 0o600))
        self.assertTrue(verify_binder_zip(data, self.plain_ws)["integrity_ok"])
        tampered = io.BytesIO()  # falsification: the same verifier must refuse a pack with one deliverable altered
        with zipfile.ZipFile(io.BytesIO(data)) as src, zipfile.ZipFile(tampered, "w", zipfile.ZIP_DEFLATED) as dst:
            for info in src.infolist():
                body = src.read(info)
                dst.writestr(info, body + b" " if info.filename.startswith("audit_binder/") else body)
        self.assertFalse(verify_binder_zip(tampered.getvalue(), self.plain_ws)["integrity_ok"])

    def test_signed_export_round_trips_through_verify_binder(self) -> None:
        target = self.out / "signed.zip"
        rc, res, _ = _cli(self.signed_ws, "export-binder", "--output", str(target), "--sign", "--authority-key", str(self.key_a))
        self.assertEqual((rc, res["signed"], res["manifest_authenticated"], res["verification_status"], res["signer_key_id"]),
                         (0, True, True, "SIGNED_INTEGRITY_VERIFIED", self.pub_a["key_id"]))
        auditor = self.tmp / "auditor_ws"
        auditor.mkdir(mode=0o700, exist_ok=True)
        pub_a = {k: self.pub_a[k] for k in ("alg", "qx", "qy", "key_id")}
        rc_v, ver, _ = _cli(auditor, "verify-binder", str(target), "--authority-pub", json.dumps(pub_a))
        self.assertEqual((rc_v, ver["verification_status"], ver["conformity_claimed"]), (0, "SIGNED_INTEGRITY_VERIFIED", False))
        pub_b = {k: self.pub_b[k] for k in ("alg", "qx", "qy", "key_id")}
        rc_w, wrong, _ = _cli(auditor, "verify-binder", str(target), "--authority-pub", json.dumps(pub_b))
        self.assertEqual((rc_w, wrong["integrity_ok"]), (2, False))
        rc_env, env_res, _ = _cli(self.signed_ws, "export-binder", "--output", str(self.out / "signed_env.zip"), "--sign",
                                  env={cli_binder_export.KEY_ENV: str(self.key_a)})  # the environment fallback
        self.assertEqual((rc_env, env_res["verification_status"]), (0, "SIGNED_INTEGRITY_VERIFIED"))

    def test_signing_fails_closed_without_a_matching_key(self) -> None:
        target = str(self.out / "refused.zip")
        self._refused(self.signed_ws, "SIGNING_REFUSED:NONINTERACTIVE_KEY_DOES_NOT_MATCH_PIN", "--output", target, "--sign", "--authority-key", str(self.key_b))
        self._refused(self.signed_ws, "SIGNING_REFUSED:NO_NONINTERACTIVE_KEY_CONFIGURED", "--output", target, "--sign")
        self._refused(self.plain_ws, "SIGNING_REFUSED:NO_PINNED_AUTHORITY", "--output", target, "--sign", "--authority-key", str(self.key_a))
        self._refused(self.signed_ws, "PINNED_AUTHORITY_REQUIRES_SIGN", "--output", target)
        self._refused(self.signed_ws, "AUTHORITY_KEY_REQUIRES_SIGN", "--output", target, "--authority-key", str(self.key_a))
        self._refused(self.signed_ws, "AUTHORITY_KEY_PATH_MUST_BE_ABSOLUTE", "--output", target, "--sign", "--authority-key", "a.pem")
        loose = self.tmp / "keys" / "loose.pem"
        shutil.copyfile(self.key_a, loose)
        os.chmod(loose, 0o644)
        self._refused(self.signed_ws, "SIGNING_REFUSED:NONINTERACTIVE_KEY_UNUSABLE", "--output", target, "--sign", "--authority-key", str(loose))

    def test_synthetic_tsa_embeds_a_deterministic_rehearsal_token(self) -> None:
        tokens = []
        for name in ("tsa_1.zip", "tsa_2.zip"):
            rc, res, _ = _cli(self.signed_ws, "export-binder", "--output", str(self.out / name), "--sign", "--authority-key", str(self.key_a), "--synthetic-tsa")
            self.assertEqual((rc, res["rehearsal_synthetic_tsa"], res["rfc3161_timestamp"], res["network_used"], res["verification_status"]),
                             (0, True, "SYNTHETIC_REHEARSAL", False, "SIGNED_INTEGRITY_VERIFIED"))
            self.assertEqual((res["rfc3161_verification"]["ok"], res["rfc3161_verification"]["policy_oid"]), (True, cli_binder_export.SYNTHETIC_TSA_POLICY_OID))
            with zipfile.ZipFile(self.out / name) as zf:
                manifest, token = zf.read(MANIFEST_NAME), zf.read(RFC3161_TOKEN_NAME)
            self.assertEqual(token, build_synthetic_timestamp_response_der(hashlib.sha256(manifest).digest(), serial=cli_binder_export.SYNTHETIC_TSA_SERIAL,
                                                                           policy_oid=cli_binder_export.SYNTHETIC_TSA_POLICY_OID))
            self.assertTrue(verify_rfc3161_timestamp_response_der(token, hashlib.sha256(manifest).digest())["ok"])
            self.assertFalse(verify_rfc3161_timestamp_response_der(token, bytes(32))["ok"])  # bound to this manifest only
            tokens.append(token)
        self.assertEqual(tokens[0], tokens[1])

    def test_tsa_url_needs_enable_network_and_runs_only_through_the_client(self) -> None:
        target = str(self.out / "net.zip")
        with mock.patch("cloud.rfc3161_tsa_client.Rfc3161TsaClient") as client:
            self._refused(self.plain_ws, "NETWORK_NOT_ENABLED", "--output", target, "--tsa-url", TSA)
            self._refused(self.plain_ws, "TSA_URL_MUST_BE_HTTPS", "--output", target, "--tsa-url", "ftp://tsa.invalid/tsr", "--enable-network")
            self.assertEqual(client.call_count, 0)
            args = argparse.Namespace(output=target, sign=False, authority_key="", tsa_url=TSA, synthetic_tsa=True, enable_network=True)
            with contextlib.redirect_stdout(io.StringIO()) as buf:
                self.assertEqual(cli_binder_export.cmd_export_binder(self.plain_ws, args), 2)
            self.assertTrue(json.loads(buf.getvalue())["refusal"].startswith("TSA_MODE_CONFLICT"))
            client.return_value.binder_token_callable.side_effect = lambda url: (lambda d: build_synthetic_timestamp_response_der(d))
            rc, res, _ = _cli(self.plain_ws, "export-binder", "--output", target, "--tsa-url", TSA, "--enable-network")
        self.assertEqual((rc, res["rfc3161_timestamp"], res["network_used"], res["rehearsal_synthetic_tsa"]), (0, "NETWORK", True, False))
        self.assertEqual(client.call_args.kwargs, {"enabled": True})
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:  # argparse group: the flags exclude each other
            cli_main.main(["export-binder", "--output", target, "--tsa-url", TSA, "--synthetic-tsa"])
        self.assertEqual(exc.exception.code, 2)

    def test_unsafe_output_destinations_are_refused(self) -> None:
        victim = self.tmp / "victim.zip"
        victim.write_bytes(b"keep")
        link = self.out / "link.zip"
        os.symlink(victim, link)
        self.addCleanup(os.unlink, link)
        fifo = self.out / "fifo.zip"
        os.mkfifo(fifo)
        self.addCleanup(os.unlink, fifo)
        (self.out / "dir.zip").mkdir()
        self.addCleanup(os.rmdir, self.out / "dir.zip")
        (self.plain_ws / "engine").mkdir(exist_ok=True)
        (self.plain_ws / ".claude").mkdir(exist_ok=True)
        for out, want in ((link, "OUTPUT_IS_SYMLINK"), (fifo, "OUTPUT_NOT_REGULAR_FILE"), (self.out / "dir.zip", "OUTPUT_IS_DIRECTORY"),
                          (f"{self.out}/../out/x.zip", "OUTPUT_PATH_TRAVERSAL_REFUSED"), (self.out / "x.txt", "OUTPUT_MUST_BE_A_ZIP_FILE_NAME"),
                          (self.out / "missing" / "x.zip", "OUTPUT_PARENT_NOT_A_DIRECTORY"),
                          (self.plain_ws / "engine" / "x.zip", "OUTPUT_IS_WORM_PROTECTED_PATH"),
                          (self.plain_ws / ".claude" / "x.zip", "OUTPUT_IS_WORM_PROTECTED_PATH")):
            with self.subTest(want=want):
                self._refused(self.plain_ws, want, "--output", str(out))
        self.assertEqual((victim.read_bytes(), os.listdir(self.plain_ws / "engine"), os.listdir(self.plain_ws / ".claude")), (b"keep", [], []))


    def test_second_pass_refusals_alias_data_dir_key_in_workspace_unpinned_tsa_and_no_ledger(self) -> None:
        alias = self.tmp / "PLAIN_WS"  # same directory as plain_ws only on a case-insensitive volume
        if alias.exists() and os.path.samestat(os.stat(alias), os.stat(self.plain_ws)):
            (self.plain_ws / "engine").mkdir(exist_ok=True)
            self._refused(self.plain_ws, "OUTPUT_IS_WORM_PROTECTED_PATH", "--output", str(alias / "ENGINE" / "x.zip"))
        self._refused(self.plain_ws, "OUTPUT_INSIDE_WORKSPACE_DATA_DIR", "--output", str(self.plain_ws / ".nomos42_data" / "x.zip"))
        inside = self.signed_ws / "inside_key.pem"
        shutil.copyfile(self.key_a, inside)
        os.chmod(inside, 0o600)
        self._refused(self.signed_ws, "SIGNING_REFUSED:NONINTERACTIVE_KEY_UNUSABLE", "--output", str(self.out / "k.zip"), "--sign", "--authority-key", str(inside))
        with mock.patch("cloud.rfc3161_tsa_client.validate_public_https_url", side_effect=lambda u: u), \
                mock.patch("cloud.rfc3161_tsa_client.default_https_transport") as net:
            self._refused(self.plain_ws, "TSA_ENDPOINT_NOT_PINNED", "--output", str(self.out / "t.zip"), "--tsa-url", "https://tsa.invalid/tsr", "--enable-network")
        self.assertEqual(net.call_count, 0)
        fresh = self.tmp / "fresh_ws"
        fresh.mkdir(exist_ok=True)
        self._refused(fresh, "WORKSPACE_NOT_BOOTSTRAPPED", "--output", str(self.out / "f.zip"))
        self.assertEqual(os.listdir(fresh), [])  # refused before the organizer wrote anything


class TestUninitializedStatus(unittest.TestCase):
    def test_fresh_workspace_reports_uninitialized_and_creates_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(os.path.realpath(tmp))
            (ws / "README.md").write_text("# fresh\n", encoding="utf-8")
            rc, res, raw = _cli(ws, "status")
            self.assertEqual((rc, res, raw), (1, UNINITIALIZED, json.dumps(UNINITIALIZED, indent=2, sort_keys=True) + "\n"))
            self.assertEqual(sorted(os.listdir(ws)), ["README.md"])  # zero `.nomos42_data`
            PersistentWormLedgerFIM(ws).create_checkpoint()  # falsification: once a ledger exists the existing charter path runs again
            rc2, res2, raw2 = _cli(ws, "status")
            self.assertEqual(rc2, 1)
            self.assertEqual(res2["status"], "DRIFT_DETECTED")
            self.assertTrue(any(a.startswith("CHARTER_VERIFICATION_FAILED:Missing Charter") for a in res2["alerts"]), res2["alerts"])
            self.assertNotIn("UNINITIALIZED", raw2)

    def test_charter_without_pinned_core_values_still_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(os.path.realpath(tmp))
            (ws / "governance").mkdir()
            shutil.copyfile(ROOT / "governance" / "AIMS_AND_GDPR_CHARTER.json", ws / "governance" / "AIMS_AND_GDPR_CHARTER.json")
            rc2, res2, raw2 = _cli(ws, "status")
            self.assertEqual(rc2, 1)
            self.assertEqual(res2["status"], "DRIFT_DETECTED")
            self.assertTrue(any(a.startswith("CHARTER_VERIFICATION_FAILED:Missing pinned CORE-VALUES-MASTER.md") for a in res2["alerts"]), res2["alerts"])
            self.assertNotIn("UNINITIALIZED", raw2)


class TestReleaseOutputDirWheelModesAndCleanRoomDoctor(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = Path(os.path.realpath(tempfile.mkdtemp(prefix="w6_t2_dist_")))
        cls.addClassCleanup(shutil.rmtree, cls.tmp, True)
        cls.data_before = tree_fingerprint(ROOT / ".nomos42_data")
        cls.ext = cls.tmp / "ext_dist"
        cls.rep = brd.build_all_release_distributions(ROOT, output_dir=cls.ext)
        cls.data_after = tree_fingerprint(ROOT / ".nomos42_data")
        cls.wheel = Path(cls.rep["wheel"]["wheel_path"])
        cls.unpacked = cls.tmp / "unpacked"
        with zipfile.ZipFile(cls.wheel) as zf:  # what pip does: extract, then apply the recorded permission bits
            for info in zf.infolist():
                os.chmod(zf.extract(info, cls.unpacked), (info.external_attr >> 16) & 0o777)

    def test_output_dir_receives_everything_and_the_workspace_nothing(self) -> None:
        self.assertEqual((self.data_after, self.rep["dist_dir"]), (self.data_before, str(self.ext)))
        paths = [v for sub in self.rep.values() if isinstance(sub, dict) for k, v in sub.items() if k.endswith("_path")]
        self.assertGreaterEqual(len(paths), 13)
        for p in paths:
            self.assertTrue(Path(p).is_file() and Path(p).parent == self.ext, p)
        link = self.tmp / "dist_link"
        os.symlink(self.ext, link)
        with self.assertRaisesRegex(PermissionError, "RELEASE_OUTPUT_DIR_IS_SYMLINK"):
            brd.build_all_release_distributions(ROOT, output_dir=link)

    def test_wheel_modes_timestamps_and_record_digests(self) -> None:
        with zipfile.ZipFile(self.wheel) as zf:
            infos = {i.filename: i for i in zf.infolist()}
            record_name = next(n for n in infos if n.endswith(".dist-info/RECORD"))
            rows = list(csv.reader(io.StringIO(zf.read(record_name).decode("utf-8"))))
            for name, digest, size in rows:
                if name == record_name:
                    self.assertEqual((digest, size), ("", ""))
                    continue
                body = zf.read(name)
                want = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(body).digest()).decode("ascii").rstrip("=")
                self.assertEqual((digest, size), (want, str(len(body))), name)
        self.assertEqual(sorted(r[0] for r in rows), sorted(infos))
        executables = {n for n in infos if brd.WHEEL_EXECUTABLE_RE.fullmatch(n)}
        for must in ("bootstrap/cli_main.py", "compliahead_mcp/compliahead_mcp_server.py", "platforms/cursor_plugin/scripts/run_mcp_bridge.py",
                     "platforms/grok_plugin/scripts/run_mcp_bridge.py", "platforms/windsurf_plugin/scripts/run_mcp_bridge.py",
                     "platforms/codex_plugin/scripts/run_mcp_bridge.py"):
            self.assertIn(must, executables)
        for name, info in infos.items():
            with self.subTest(name=name):
                self.assertEqual(info.external_attr, (0o100755 if name in executables else 0o100644) << 16)
                self.assertEqual(info.date_time, brd.REPRO_ZIP_DT)  # the builder's fixed timestamp (2026-01-01), never the file mtime
        self.assertFalse(any(n.startswith("mcp/") for n in infos))
        second = self.tmp / "second_wheel"
        second.mkdir(mode=0o700)
        again = brd.build_pep427_wheel(ROOT, second)
        self.assertEqual(again["wheel_sha256"], self.rep["wheel"]["wheel_sha256"])  # byte-for-byte reproducible

    def test_sdist_bridge_modes_sdk_mcp_layout_and_help_builds_nothing(self) -> None:
        with tarfile.open(self.rep["sdist"]["sdist_path"], "r:gz") as tf:
            modes = {m.name.split("/", 1)[1]: m.mode & 0o777 for m in tf.getmembers() if m.isfile()}
        for rel in ("bootstrap/cli_main.py", "mcp/compliahead_mcp_server.py", *(f"platforms/{p}_plugin/scripts/run_mcp_bridge.py" for p in ("cursor", "grok", "windsurf", "codex"))):
            self.assertEqual(modes[rel], 0o755, rel)
        self.assertEqual(modes["bootstrap/cli_binder_export.py"], 0o644)
        sdk = self.tmp / "site_packages_like"
        shutil.copytree(self.unpacked / "compliahead_mcp", sdk / "compliahead_mcp")
        (sdk / "mcp").mkdir()
        (sdk / "mcp" / "__init__.py").write_text("", encoding="utf-8")  # an unrelated MCP SDK beside the wheel
        self.assertEqual(doc.workspace_layout(sdk), doc.LAYOUT_WHEEL)
        with mock.patch.object(brd, "build_all_release_distributions") as build, contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as exc:
            brd.main(["--help"])
        self.assertEqual((exc.exception.code, build.call_count), (0, 0))

    def test_pyproject_lists_every_shipped_platform_directory(self) -> None:
        st = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["setuptools"]
        data = st["package-data"]
        for pkg, globs in (("platforms.homebrew", ["*.rb"]), ("platforms.winget", ["*.yaml"]), ("platforms.cursor_plugin.scripts", ["*.py"]),
                           ("platforms.grok_plugin.scripts", ["*.py"]), ("platforms.windsurf_plugin.scripts", ["*.py"])):
            with self.subTest(pkg=pkg):
                self.assertIn(pkg, st["packages"])
                self.assertEqual(data[pkg], globs)
                self.assertTrue(list((ROOT / pkg.replace(".", "/")).glob(globs[0])))  # the glob ships at least one file
        self.assertEqual(data["platforms.supabase_zk_shadow"], ["*.sql"])
        missing = [p for p in st["packages"] if not (ROOT / st.get("package-dir", {}).get(p, p.replace(".", "/"))).is_dir()]
        self.assertEqual(missing, [])  # setuptools refuses a listed package whose directory does not exist

    def _doctor(self, *argv: str) -> tuple[int, dict]:
        proc = subprocess.run([PY, "-I", "-B", str(self.unpacked / "scripts" / "category_b_readiness_doctor.py"), *argv], capture_output=True,
                              text=True, timeout=600, check=False, cwd=self.tmp, env={k: os.environ[k] for k in ("PATH", "HOME") if k in os.environ})
        return proc.returncode, json.loads(proc.stdout)

    def test_readiness_doctor_runs_from_the_unpacked_wheel(self) -> None:
        self.assertEqual((doc.workspace_layout(ROOT), doc.workspace_layout(self.unpacked)), (doc.LAYOUT_SOURCE, doc.LAYOUT_WHEEL))
        rc, rep = self._doctor()
        self.assertEqual((rc, rep["ok"], rep["layout"], rep["workspace"], rep["structural_failures"], rep["conformity"], rep["network_used"]),
                         (0, True, "UNPACKED_WHEEL", str(self.unpacked), [], "NOT CLAIMED", False))
        self.assertEqual({p["mode"] for p in rep["tiers"]["tier_3_marketplace_bundles"]["plugin_bridges"].values()}, {"666"} if sys.platform == "win32" else {"755"})
        rc_fx, fx = self._doctor("--offline-fixtures")
        rehearsal = fx["tiers"]["tier_3_marketplace_bundles"]["rehearsal"]
        self.assertEqual((rc_fx, fx["mode"], rehearsal["ok"], rehearsal["skipped"]), (0, "LOCAL_AUDIT", None, doc.WHEEL_REHEARSAL_SKIPPED))
        self.assertIn("OFFLINE_FIXTURES_REHEARSAL", fx["not_checked"])  # a skipped rehearsal is never reported as passed
        if sys.platform != "win32":
            bridge = self.unpacked / "platforms" / "grok_plugin" / "scripts" / "run_mcp_bridge.py"
            os.chmod(bridge, 0o644)  # falsification: a lost exec bit is structural again
            try:
                rc_bad, bad = self._doctor()
            finally:
                os.chmod(bridge, 0o755)
            self.assertEqual(rc_bad, 2)
            self.assertIn("PLUGIN_BRIDGE_MODE_NOT_0755:platforms/grok_plugin/scripts/run_mcp_bridge.py:644", bad["structural_failures"])


if __name__ == "__main__":
    unittest.main()
