"""V1 Wave 2 Lane 1: cross-OS file locks, public-HTTPS SSRF guard, live binder signing, 256-bit TSA fields, v1 CLI and Studio routes."""
import argparse, ast, base64, contextlib, hashlib, http.client, io, json, os, re, shutil, ssl, subprocess, sys, tempfile, types  # noqa: E401
import unittest, unittest.mock, urllib.request, urllib.response, zipfile  # noqa: E401
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [] if str(ROOT) in sys.path else [str(ROOT)]

from apps.autopilot import binder_templates  # noqa: E402
from apps.autopilot.binder_organizer import AutopilotOrganizer  # noqa: E402
from apps.autopilot.binder_verifier import verify_binder_zip  # noqa: E402
from apps.command_center.server import CommandCenterStudio  # noqa: E402
from apps.command_center.surface_routes import packaged_file  # noqa: E402
from arena import jcs_and_tsa as tsa  # noqa: E402
from bootstrap import fs_file_lock as fl  # noqa: E402
from bootstrap.authority_signer import generate_private_pem, public_point_from_pem, sign_with_pem  # noqa: E402
from bootstrap.cli_main import build_parser  # noqa: E402
from bootstrap.cli_v1_commands import V1_SUBCOMMANDS, resolve_noninteractive_authority_signer  # noqa: E402
from cloud import https_transport_guard as guard  # noqa: E402
from cloud.rfc3161_tsa_client import Rfc3161TsaClient, TsaClientError, default_https_transport  # noqa: E402
from cloud.statutory_delta_feed import StatutoryDeltaError, StatutoryDeltaFetcher, _default_https_get as feed_get, signing_message  # noqa: E402
from cloud.trademark_docket_oracles import DocketOracleError, TrademarkDocketOracle, default_https_get as docket_get  # noqa: E402
from cloud.zk_companion_relay import CompanionRelayClient  # noqa: E402
from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
from engine.p256_verify import p256_key_id  # noqa: E402
from patches.staged.integrity_ledger_v23_win32_lock import MARKER as IL_MARKER, render_win32_safe_integrity_ledger  # noqa: E402
from patches.staged.policy_gate_v23_win32_lock import MARKER, render_win32_safe_policy_gate  # noqa: E402
from readiness.verifier import ReadinessOracle  # noqa: E402

inferred_anger_or_yelling: bool = False
PY = "/opt/homebrew/bin/python3" if Path("/opt/homebrew/bin/python3").exists() else sys.executable
NODE = shutil.which("node") or ("/opt/homebrew/bin/node" if Path("/opt/homebrew/bin/node").exists() else None)
OFFLINE_JS = ROOT / "apps/command_center/static/offline_auditor_verifier.js"
REMEDIATED = ("cloud/statutory_delta_feed.py", "cloud/zk_bridge_cli.py", "apps/command_center/autopilot_detail_routes.py", "apps/verification/guardian_keystore.py", "apps/autopilot/binder_organizer.py")
MANIFEST, SIG, ISO = "MANIFEST_SHA256.json", "MANIFEST_SIGNATURE.json", "audit_binder/03_ISO_42001_SOA_AND_READINESS.json"
ENV_KEY, GET_HDR = "NOMOS42_AUTHORITY_PRIVKEY_PATH", {"Host": "localhost:8432"}
WIN32_SIM = r"""import importlib, importlib.util, json, subprocess, sys, tempfile, types
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from patches.staged.integrity_ledger_v23_win32_lock import render_win32_safe_integrity_ledger
from patches.staged.policy_gate_v23_win32_lock import render_win32_safe_policy_gate
calls, td = [], Path(tempfile.mkdtemp())
fake = types.ModuleType("msvcrt"); fake.LK_LOCK, fake.LK_NBLCK, fake.LK_UNLCK = 1, 2, 0; fake.locking = lambda fd, mode, n: calls.append(mode)
sys.modules["fcntl"], sys.modules["msvcrt"] = None, fake
for mod_name, rel, fn in (("engine.integrity_ledger", "engine/integrity_ledger.py", render_win32_safe_integrity_ledger), ("engine.policy_gate", "engine/policy_gate.py", render_win32_safe_policy_gate)):
    tp = td / rel.replace("/", "_"); tp.write_text(fn(Path(sys.argv[1], rel).read_text("utf-8")), "utf-8")
    sp = importlib.util.spec_from_file_location(mod_name, tp); m = importlib.util.module_from_spec(sp); sys.modules[mod_name] = m; sp.loader.exec_module(m)
mods = [importlib.import_module(m).__name__ for m in sys.argv[2:]]
ws = Path(tempfile.mkdtemp()); (ws / "README.md").write_text("# w32\n", "utf-8"); sys.modules["engine.integrity_ledger"].PersistentWormLedgerFIM(ws).create_checkpoint()
pg = object.__new__(sys.modules["engine.policy_gate"].PolicyGate); pg.ledger = types.SimpleNamespace(data_dir=Path(tempfile.mkdtemp()))
with pg._transition_lock(): pass  # noqa: E701
print(json.dumps({"mods": mods, "calls": calls, "fs_lock_uses_msvcrt": importlib.import_module("bootstrap.fs_file_lock")._use_msvcrt()}))"""
NODE_TSR = r"""const [js, good, bad, dig] = process.argv.slice(1), fs = require("fs"), v = require(js), d = Uint8Array.from(Buffer.from(dig, "hex"));
(async () => process.stdout.write(JSON.stringify({ good: await v.verifyTimestampToken(new Uint8Array(fs.readFileSync(good)), d), bad: await v.verifyTimestampToken(new Uint8Array(fs.readFileSync(bad)), d) })))();"""

def _keypair(ws: Path) -> tuple[bytes, dict[str, str]]:
    qx, qy = public_point_from_pem(ws, pem := generate_private_pem(ws))
    return pem, {"alg": "ES256", "qx": qx, "qy": qy, "key_id": p256_key_id(qx, qy), "store": "external"}

def _write_0600(path: Path, data: bytes, mode: int = 0o600) -> Path:
    path.write_bytes(data); os.chmod(path, mode); return path

def _rewrite(zip_bytes: bytes, changes: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as src, zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as dst:
        for name in src.namelist():
            dst.writestr(name, changes.get(name, src.read(name)))
    return out.getvalue()

def _truncated_signed_data(tsr: bytes) -> bytes:
    """Rebuild a TimeStampResp whose SignedData has 3 elements (digestAlgorithms dropped)."""
    enc, kids = tsa._encode_der_tlv, (lambda node: tsa.der_children(tsr, node[1], node[2]))
    tlv = lambda node: enc(node[0], tsr[node[1]:node[2]])  # noqa: E731
    top = tsa.der_read_tlv(tsr, 0, len(tsr)); status, token = tsa.der_children(tsr, top[1], top[2])
    oid, wrap = kids(token); signed = kids(kids(wrap)[0])
    return enc(0x30, tlv(status) + enc(0x30, tlv(oid) + enc(0xA0, enc(0x30, b"".join(tlv(n) for i, n in enumerate(signed) if i != 1)))))

def _redirecting(code: int):  # noqa: ANN202
    def https_open(self, req):  # noqa: ANN001,ANN202
        hdrs = http.client.HTTPMessage()
        hdrs["Location"] = "https://169.254.169.254/latest/meta-data/"
        resp = urllib.response.addinfourl(io.BytesIO(b""), hdrs, req.full_url, code)
        resp.msg = "Redirect"
        return resp
    return https_open

def _cli(ws: Path, *argv: str, env_extra: dict[str, str] | None = None) -> tuple[int, dict]:
    out = io.StringIO()
    with unittest.mock.patch.dict(os.environ, {"COMPLIAHEAD_ROOT": str(ws), **(env_extra or {})}), contextlib.redirect_stdout(out):
        args = build_parser().parse_args(list(argv)); code = args.func(args)
    return code, json.loads(out.getvalue())

class TestCrossOsFileLock(unittest.TestCase):
    def test_posix_contention_timeout_mode_shared_and_refusals(self) -> None:
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        lock = tmp / "x.lock"
        with fl.exclusive_file_lock(lock):
            with self.assertRaisesRegex(fl.FileLockTimeout, "FILE_LOCK_TIMEOUT"), fl.exclusive_file_lock(lock, timeout_sec=0.05):
                pass
        if sys.platform != "win32":
            self.assertEqual(lock.stat().st_mode & 0o777, 0o600)
            with fl.exclusive_file_lock(lock, shared=True), fl.exclusive_file_lock(lock, shared=True, timeout_sec=0.05): pass
        os.symlink(lock, tmp / "link.lock")
        self.assertRaises(OSError, lambda: fl.exclusive_file_lock(tmp / "link.lock").__enter__())
        if hasattr(os, "mkfifo"):
            os.mkfifo(tmp / "fifo")
            self.assertRaisesRegex(PermissionError, "NOT_REGULAR", lambda: fl.exclusive_file_lock(tmp / "fifo").__enter__())
    def test_win32_msvcrt_path_is_used_when_fcntl_is_absent(self) -> None:
        tmp, calls, busy = Path(self.enterContext(tempfile.TemporaryDirectory())), [], {"left": 2}
        def locking(fd: int, mode: int, n: int) -> None:  # noqa: E306
            calls.append(mode)
            if mode == 2 and busy["left"] > 0:
                busy["left"] -= 1
                raise OSError(13, "locked")
        fake = types.SimpleNamespace(LK_NBLCK=2, LK_UNLCK=0, locking=locking)
        with unittest.mock.patch.object(fl, "fcntl", None), unittest.mock.patch.object(fl, "msvcrt", fake):
            with fl.exclusive_file_lock(tmp / "w.lock", timeout_sec=5) as fd:
                self.assertEqual(os.fstat(fd).st_size, 1)  # msvcrt needs a byte to lock
            self.assertEqual(calls, [2, 2, 2, 0])
            busy["left"] = 10**6
            self.assertRaises(fl.FileLockTimeout, lambda: fl.exclusive_file_lock(tmp / "w.lock", timeout_sec=0.05).__enter__())
            with unittest.mock.patch.object(fake, "locking", unittest.mock.Mock(side_effect=OSError(9, "bad fd"))): self.assertRaisesRegex(OSError, "bad fd", lambda: fl.exclusive_file_lock(tmp / "w.lock", timeout_sec=5).__enter__())  # noqa: E501,E701
            busy["left"], calls[:] = 0, []
            with fl.exclusive_file_lock(tmp / "w.lock", timeout_sec=None):
                pass
            self.assertEqual(calls, [2, 0])
    def test_remediated_files_have_no_fcntl_import(self) -> None:
        for rel in REMEDIATED:
            nodes = list(ast.walk(ast.parse((ROOT / rel).read_text(encoding="utf-8"))))
            names = {a.name for n in nodes if isinstance(n, ast.Import) for a in n.names} | {n.module for n in nodes if isinstance(n, ast.ImportFrom)}
            self.assertNotIn("fcntl", names, rel)
            self.assertIn("bootstrap.fs_file_lock", names, rel)
    def test_win32_import_simulation_with_both_staged_engine_renderers(self) -> None:
        proc = subprocess.run([PY, "-I", "-c", WIN32_SIM, str(ROOT), *(r[:-3].replace("/", ".") for r in REMEDIATED)], capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr[-1500:])
        out = json.loads(proc.stdout)
        self.assertEqual((len(out["mods"]), out["fs_lock_uses_msvcrt"], out["calls"][-2:]), (5, True, [1, 0]))
        self.assertGreaterEqual(len(out["calls"]), 4)  # ledger checkpoint lock/unlock + policy_gate transition lock/unlock
    def test_engine_win32_renderers_are_idempotent_parseable_and_refuse_unknown_shapes(self) -> None:
        for rel, fn, mark, cap in (("engine/policy_gate.py", render_win32_safe_policy_gate, MARKER, 380),
                                   ("engine/integrity_ledger.py", render_win32_safe_integrity_ledger, IL_MARKER, 315)):
            rendered = fn((ROOT / rel).read_text(encoding="utf-8"))
            self.assertTrue(mark in rendered and "msvcrt.LK_UNLCK" in rendered and fn(rendered) == rendered)
            self.assertLessEqual(len(rendered.splitlines()), cap)
            self.assertRaisesRegex(ValueError, "FCNTL_USES_UNEXPECTED", fn, "import os\n")

class TestHttpsTransportGuard(unittest.TestCase):
    def test_url_and_address_policy(self) -> None:
        for url in ("https://127.0.0.1/", "https://10.0.0.1/", "https://192.168.1.1/", "https://169.254.169.254/latest/", "https://[::ffff:169.254.169.254]/",
                    "https://100.64.0.1/", "https://2130706433/", "https://0x7f.1/", "https://localhost/", "https://svc.internal/", "https://example.com:8443/",
                    "http" + "://example.com/", "https://user@example.com/", "https://example.com/#f", "https://single/"):
            self.assertRaises(guard.HttpsTransportSecurityError, guard.validate_public_https_url, url)
        for url in ("https://relay.example", "https://tsa.example.test/tsr", "https://feed.example.test/delta.json", "https://example.com:443/x"):
            self.assertEqual(guard.validate_public_https_url(url), url)
        for ip in ("127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.0.1", "169.254.169.254", "::ffff:169.254.169.254", "100.64.0.1", "::1", "fd00::1", "64:ff9b::a9fe:a9fe", "0.0.0.0"):
            self.assertFalse(guard.is_public_unicast_ip(ip), ip)
        self.assertTrue(guard.is_public_unicast_ip("93.184.216.34") and guard.is_public_unicast_ip("2606:2800:220:1:248:1893:25c8:1946"))
        for build in (lambda: Rfc3161TsaClient(pinned_endpoints=frozenset({"https://127.0.0.1/tsr"})), lambda: StatutoryDeltaFetcher("https://10.0.0.1/x.json", {}),
                      lambda: CompanionRelayClient("https://169.254.169.254"), lambda: TrademarkDocketOracle("USPTO", url_template="https://localhost/{serial}")):
            self.assertRaises((TsaClientError, StatutoryDeltaError, DocketOracleError, ValueError), build)
    def test_dns_rebinding_dual_record_is_refused_before_any_dial(self) -> None:
        dual = lambda *a: [(2, 1, 6, "", (ip, 443)) for ip in ("93.184.216.34", "127.0.0.1")]  # noqa: E731
        with unittest.mock.patch("socket.create_connection") as dial:
            conn = guard.PinnedPublicHTTPSConnection("relay.example", 443); conn.resolver = dual
            self.assertRaisesRegex(guard.HttpsTransportSecurityError, "NON_PUBLIC_ADDRESS:127.0.0.1", conn.connect)
            with self.assertRaisesRegex(guard.HttpsTransportSecurityError, "NON_PUBLIC_ADDRESS:127.0.0.1"):
                guard.build_safe_https_opener(resolver=dual).open(urllib.request.Request("https://relay.example/v1/x"), timeout=2)
            dial.assert_not_called()
            dial.side_effect = ConnectionRefusedError("stop after dial"); conn.resolver = lambda *a: [(2, 1, 6, "", ("93.184.216.34", 443))]
            self.assertRaises(ConnectionRefusedError, conn.connect)
            self.assertEqual(dial.call_args.args[0], ("93.184.216.34", 443))
    def test_redirects_are_refused_across_all_four_cloud_clients(self) -> None:
        for code in (301, 302, 303, 307, 308):
            want = f"HTTPS_REDIRECT_REFUSED:{code}"
            with self.subTest(code=code), unittest.mock.patch.object(guard.PinnedPublicHTTPSHandler, "https_open", _redirecting(code)):
                self.assertRaisesRegex(TsaClientError, "TSA_TRANSPORT_REFUSED:" + want, default_https_transport, "https://tsa.example.test/tsr", b"q", {}, 2.0)
                self.assertRaisesRegex(DocketOracleError, "DOCKET_TRANSPORT_REFUSED:" + want, docket_get, "https://tsdrapi.uspto.gov/ts/cd/casestatus/sn1/info.xml", {}, 2.0)
                self.assertRaisesRegex(StatutoryDeltaError, "STATUTORY_DELTA_TRANSPORT_REFUSED:" + want, feed_get, "https://feed.example.test/delta.json", {}, 2.0)
                self.assertEqual(CompanionRelayClient("https://relay.example", enabled=True).fetch_envelope("Y2hhbGxlbmdl")["reason"], "ZK_RELAY_REFUSED:" + want)
    def test_openers_have_no_proxy_no_plain_handlers_and_tls_1_2(self) -> None:
        for opener in (guard.build_safe_https_opener(), CompanionRelayClient("https://relay.example")._opener):
            self.assertFalse(any(isinstance(h, urllib.request.ProxyHandler) for h in opener.handlers))
            self.assertFalse(any(hasattr(h, f"{s}_open") for h in opener.handlers for s in ("http", "file", "ftp", "data")))
            tls = [h for h in opener.handlers if isinstance(h, urllib.request.HTTPSHandler)]
            self.assertTrue(tls and all(h._context.minimum_version >= ssl.TLSVersion.TLSv1_2 for h in tls))

class TestLiveBinderSigning(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ws, cls.keys = (Path(cls.enterClassContext(tempfile.TemporaryDirectory())) for _ in range(2))
        (cls.ws / "README.md").write_text("# wave2 lane1\n", encoding="utf-8")
        PersistentWormLedgerFIM(cls.ws).create_checkpoint()
        cls.pem, cls.pub = _keypair(cls.ws)
        (anchors := cls.ws / ".nomos42_data" / "anchors").mkdir(parents=True, exist_ok=True)
        (anchors / "fim_authority_pub.json").write_text(json.dumps(cls.pub), encoding="utf-8")
        cls.key = _write_0600(cls.keys / "authority.pem", cls.pem)
        cls.studio = CommandCenterStudio(workspace_root=cls.ws, origin="http://localhost:8432")
        cls.post_hdr = {**GET_HDR, "Origin": "http://localhost:8432", "X-CompliAhead-CSRF": cls.studio.csrf_token}
        if cls.studio.dispatch_request("POST", "/api/autopilot/scan-now", cls.post_hdr, b"{}")[0] != 200:
            raise AssertionError("Explicit binder scan failed")
    def _post(self, route: str, body: dict) -> tuple[int, dict]:
        code, _, raw = self.studio.dispatch_request("POST", route, self.post_hdr, json.dumps(body).encode("utf-8"))
        return code, json.loads(raw)
    def _get(self, route: str) -> tuple[int, dict, bytes]:
        return self.studio.dispatch_request("GET", route, GET_HDR)
    def test_p0_a1_requirements_lock_binder_calls_verify_all_by_keyword(self) -> None:
        ws = Path(self.enterContext(tempfile.TemporaryDirectory())); (ws / "governance").mkdir()
        shutil.copy(ROOT / "governance/REQUIREMENTS_LOCK.json", ws / "governance")
        with unittest.mock.patch.object(ReadinessOracle, "verify_all", autospec=True, side_effect=ReadinessOracle.verify_all) as spy:
            summary = AutopilotOrganizer(ws).build_full_audit_binder()
        self.assertEqual(spy.call_args.kwargs, {"run_tests": False}); self.assertTrue(summary["binder_deliverables"])
    def test_p0_c2_signed_pack_verifies_and_clause_tip_removal_is_refused(self) -> None:
        with unittest.mock.patch.dict(os.environ, {ENV_KEY: str(self.key)}):
            signer, reason = resolve_noninteractive_authority_signer(self.ws)
            code, hdrs, pack = self._get("/api/autopilot/binder.zip")
            local = self._post("/api/auditor/verify-binder", {"use_local_binder": True})[1]
        self.assertEqual((reason, code, hdrs["X-CompliAhead-Manifest-Signed"], hdrs["Content-Type"]), ("OK", 200, "1", "application/zip"))
        out = verify_binder_zip(pack, self.ws)
        self.assertTrue(out["integrity_ok"] and out["manifest_authenticated"] and out["clauses_ok"] and not out["conformity_claimed"], out)
        self.assertEqual((local["integrity_ok"], local["verification_status"], "unsigned_local_preview" in local), (True, "SIGNED_INTEGRITY_VERIFIED", False))
        doc = json.loads(zipfile.ZipFile(io.BytesIO(pack)).read(ISO))
        self.assertIn("chain_tip_hash", doc.pop("worm_binding"))
        new = json.dumps(doc, indent=2, sort_keys=True).encode("utf-8")
        manifest = json.loads(zipfile.ZipFile(io.BytesIO(pack)).read(MANIFEST))
        for item in manifest["binder_deliverables"]:
            item["sha256"] = hashlib.sha256(new).hexdigest() if f"audit_binder/{item['filename']}" == ISO else item["sha256"]
        raw_manifest = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
        forged = _rewrite(pack, {ISO: new, MANIFEST: raw_manifest, SIG: binder_templates.build_manifest_signature(raw_manifest, signer)})
        res = verify_binder_zip(forged, self.ws)
        self.assertEqual((res["digests_ok"], res["manifest_authenticated"], res["integrity_ok"], res["binder_tips_found_in_local_chain"][ISO.split("/", 1)[1]]), (True, True, False, False))
    def test_pinned_key_without_noninteractive_signer_is_an_unsigned_local_preview(self) -> None:
        with unittest.mock.patch.dict(os.environ):
            os.environ.pop(ENV_KEY, None)
            _, hdrs, _ = self._get("/api/autopilot/binder.zip")
            code, out = self._post("/api/auditor/verify-binder", {"use_local_binder": True})
        self.assertEqual((hdrs["X-CompliAhead-Manifest-Signed"], hdrs["X-CompliAhead-Unsigned-Local-Preview"]), ("0", "NO_NONINTERACTIVE_KEY_CONFIGURED"))
        self.assertEqual((code, out["integrity_ok"], out["unsigned_local_preview"], out["manifest_signature"]["reason"], out["verification_status"]),
                         (200, False, True, "SIGNATURE_REQUIRED_BY_PINNED_KEY_BUT_ABSENT", "INTEGRITY_NOT_VERIFIED"))
    def test_encrypted_mismatched_unsafe_or_in_workspace_keys_are_refused_without_prompting(self) -> None:
        enc_blob = b"-----BEGIN ENCRYPTED " + b"PRIVATE KEY-----\nMIIB\n-----END ENCRYPTED " + b"PRIVATE KEY-----\n"
        enc, other = _write_0600(self.keys / "enc.pem", enc_blob), _write_0600(self.keys / "other.pem", generate_private_pem(self.ws))
        loose, inside = _write_0600(self.keys / "loose.pem", self.pem, 0o644), _write_0600(self.ws / "inside.pem", self.pem)
        self.addCleanup(inside.unlink)
        cases = {enc: "NONINTERACTIVE_KEY_ENCRYPTED_OR_NOT_PEM", other: "NONINTERACTIVE_KEY_DOES_NOT_MATCH_PIN", inside: "NONINTERACTIVE_KEY_UNUSABLE:PermissionError", **({loose: "NONINTERACTIVE_KEY_UNUSABLE:PermissionError"} if sys.platform != "win32" else {})}
        for path, reason in cases.items():
            with unittest.mock.patch.dict(os.environ, {ENV_KEY: str(path)}):
                self.assertEqual(resolve_noninteractive_authority_signer(self.ws), (None, reason))
    def test_v1_studio_routes(self) -> None:
        code, _, raw = self._get("/api/v1/capabilities"); caps = json.loads(raw)
        self.assertEqual((code, caps["api_version"], caps["cli_subcommands"], caps["network"]["default"]), (200, "v1", list(V1_SUBCOMMANDS), "OFF"))
        self.assertEqual((caps["conformity_claimed"], caps["legal_conclusion"], caps["authority_signer"]["pinned_authority_present"]), (False, False, True))
        code, _, raw = self._get("/api/statutory-delta/status")
        self.assertEqual((code, json.loads(raw)["current_sequence"], json.loads(raw)["network_used"]), (200, 0, False))
        with unittest.mock.patch.dict(os.environ, {ENV_KEY: str(self.key)}):
            b64 = base64.b64encode(self._get("/api/autopilot/binder.zip")[2]).decode("ascii")
        for key_id, status in ((self.pub["key_id"], "SIGNED_INTEGRITY_VERIFIED"), ("f" * 32, "INTEGRITY_NOT_VERIFIED")):
            self.assertEqual(self._post("/api/auditor/verify-binder-pack", {"binder_zip_b64": b64, "expected_key_id": key_id})[1]["verification_status"], status)
        self.assertEqual(self._post("/api/auditor/verify-binder-pack", {"binder_zip_b64": b64, "expected_key_id": "xyz"})[0], 400)
        docket = {"registry": "USPTO", "candidate": "CompliAhead", "docket_payload": json.dumps({"markText": "COMPLIAHEAD", "serialNumber": "97123456"})}
        for extra in ({"source_url": "http" + "://tsdrapi.uspto.gov/x"}, {"source_url": "https://127.0.0.1/x"}, {"source_url": ""}, {"source_url": "https://tsdrapi.uspto.gov/ts/cd/casestatus/sn97123456/info.xml", "docket_payload": "{}"}):
            code, out = self._post("/api/trademark-docket/screen-offline", {**docket, **extra})
            self.assertEqual((code, out["legal_conclusion"]), (400, False))
        code, out = self._post("/api/trademark-docket/screen-offline", {**docket, "source_url": "https://tsdrapi.uspto.gov/ts/cd/casestatus/sn97123456/info.xml"})
        self.assertEqual((code, out["legal_conclusion"], out["network_used"], out["candidate_conflict_count"], any(c["legal_conclusion"] for c in out["candidate_conflicts"])), (200, False, False, 1, False))
    def test_packaged_file_resolves_per_package_and_skips_symlinks(self) -> None:
        self.assertEqual(packaged_file("platforms/vscode_extension/extension.js").resolve(), (ROOT / "platforms/vscode_extension/extension.js").resolve())
        site = Path(self.enterContext(tempfile.TemporaryDirectory())); (pkg := site / "wave2_fake_pkg").mkdir()
        (pkg / "__init__.py").write_text("", encoding="utf-8"); (pkg / "real.txt").write_text("x", encoding="utf-8")
        os.symlink(pkg / "real.txt", pkg / "link.txt")
        with unittest.mock.patch.object(sys, "path", [str(site), *sys.path]):
            self.assertEqual(packaged_file("wave2_fake_pkg/real.txt").resolve(), (pkg / "real.txt").resolve())
            self.assertIsNone(packaged_file("wave2_fake_pkg/link.txt"))
            self.assertIsNone(packaged_file("wave2_fake_pkg/absent.txt"))

class TestTimestamp256BitFields(unittest.TestCase):
    SERIAL, NONCE, DIGEST = (1 << 255) | 7, (1 << 255) | 9, hashlib.sha256(b"wave2-lane1").digest()
    def _tokens(self) -> tuple[bytes, bytes]:
        good = tsa.build_synthetic_timestamp_response_der(self.DIGEST, serial=self.SERIAL, nonce=self.NONCE)
        return good, _truncated_signed_data(good)
    def test_python_accepts_256_bit_serial_and_nonce_and_refuses_three_element_signed_data(self) -> None:
        good, bad = self._tokens()
        res = tsa.verify_rfc3161_timestamp_response_der(good, self.DIGEST, expected_nonce=self.NONCE)
        self.assertEqual((res["ok"], res["serial_number"], res["nonce"]), (True, self.SERIAL, self.NONCE))
        self.assertEqual(tsa.verify_rfc3161_timestamp_response_der(bad, self.DIGEST)["reason"], "CMS_SIGNED_DATA_TRUNCATED")
    @unittest.skipUnless(NODE, "node not installed")
    def test_node_verifier_matches(self) -> None:
        tmp, (good, bad) = Path(self.enterContext(tempfile.TemporaryDirectory())), self._tokens()
        (tmp / "package.json").write_text("{}", encoding="utf-8"); shutil.copyfile(OFFLINE_JS, tmp / "v.js")
        (tmp / "g.tsr").write_bytes(good); (tmp / "b.tsr").write_bytes(bad)
        proc = subprocess.run([NODE, "-e", NODE_TSR, str(tmp / "v.js"), str(tmp / "g.tsr"), str(tmp / "b.tsr"), self.DIGEST.hex()], cwd=tmp, capture_output=True, text=True, timeout=120, check=False)
        out = json.loads(proc.stdout or "{}")
        self.assertEqual((out["good"]["ok"], out["good"]["serial_number"], out["good"]["nonce"]), (True, str(self.SERIAL), str(self.NONCE)), proc.stderr[-800:])
        self.assertEqual((out["bad"]["ok"], out["bad"]["reason"]), (False, "CMS_SIGNED_DATA_TRUNCATED"))

class TestV1Cli(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ws, cls.tmp = (Path(cls.enterClassContext(tempfile.TemporaryDirectory())) for _ in range(2))
        (cls.ws / "README.md").write_text("# cli\n", encoding="utf-8")
        PersistentWormLedgerFIM(cls.ws).create_checkpoint()
        cls.pem, cls.pub = _keypair(cls.ws)
    def test_all_eight_subcommands_and_mcp_http_remote_flags_are_registered(self) -> None:
        sub = next(a for a in build_parser()._actions if isinstance(a, argparse._SubParsersAction))
        self.assertLessEqual(set(V1_SUBCOMMANDS), set(sub.choices))
        with unittest.mock.patch("platforms.agent_ecosystems.remote_mcp_apps_server.cli_launch_remote_mcp_server", return_value=0) as spy:
            a = build_parser().parse_args(["mcp-http", "--host", "127.0.0.1", "--port", "9431", "--allow-remote", "--require-auth",
                                           "--public-base-url", "https://compliahead.org", "--allowed-host", "compliahead.org", "--allowed-host", "mcp.compliahead.org"])
            self.assertEqual(a.func(a), 0); argv = spy.call_args.args[0]
            self.assertTrue(all(x in argv for x in ("--allow-remote", "--require-auth", "--public-base-url", "https://compliahead.org", "mcp.compliahead.org")))
    def test_wrapper_status_creates_nothing_and_self_test_passes(self) -> None:
        fresh = Path(self.enterContext(tempfile.TemporaryDirectory()))
        env = {**{k: v for k, v in os.environ.items() if k in ("HOME", "PATH", "LANG")}, "COMPLIAHEAD_ROOT": str(fresh)}
        for argv, key in ((["statutory-delta", "--status"], "current_sequence"), (["tsa-timestamp", "--synthetic-self-test"], "checks")):
            proc = subprocess.run([PY, "-I", str(ROOT / "compliahead"), *argv], capture_output=True, text=True, env=env, timeout=120, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr[-800:])
            self.assertIn(key, json.loads(proc.stdout))
        self.assertFalse((fresh / ".nomos42_data").exists())
    def test_tsa_trademark_and_statutory_delta(self) -> None:
        (tsr := self.tmp / "t.tsr").write_bytes(tsa.build_synthetic_timestamp_response_der(b"\xab" * 32, serial=(1 << 255) | 3, nonce=(1 << 255) | 5))
        verify = ("tsa-timestamp", "--digest-hex", "ab" * 32, "--verify-tsr", str(tsr), "--nonce")
        self.assertEqual(_cli(self.ws, *verify, str((1 << 255) | 5))[1]["verification"]["nonce"], str((1 << 255) | 5))
        code, out = _cli(self.ws, *verify, "6")
        self.assertEqual((code, out["ok"], out["verification"]["reason"]), (2, False, "TSTINFO_NONCE_MISMATCH"))
        self.assertEqual(_cli(self.ws, "tsa-timestamp", "--digest-hex", "ab" * 32, "--endpoint", "https://tsa.example.test/tsr")[0], 2)
        self.assertIn("TSA_MODE_CONFLICT", _cli(self.ws, *verify, "5", "--endpoint", "https://tsa.example.test/tsr", "--enable-network")[1]["refusal"])
        self.assertEqual(_cli(self.ws, "tsa-timestamp", "--digest-hex", "ab" * 32)[1]["mode"], "BUILD_QUERY")
        (fx := self.tmp / "docket.json").write_text(json.dumps({"markText": "COMPLIAHEAD", "serialNumber": "97123456"}), encoding="utf-8")
        code, out = _cli(self.ws, "trademark-docket", "--candidate", "CompliAhead", "--registry", "uspto", "--serial", "97123456", "--fixture-file", str(fx))
        self.assertEqual((code, out["legal_conclusion"], out["candidate_conflict_count"], out["docket"]["source_url"][:15]), (0, False, 1, "fixture:sha256:"))
        with unittest.mock.patch("cloud.trademark_docket_oracles.default_https_get", return_value=(200, {"content-type": "application/json"}, fx.read_bytes())) as net:
            self.assertEqual(_cli(self.ws, "trademark-docket", "--candidate", "CompliAhead", "--registry", "USPTO", "--serial", "97123456", "--enable-network",
                                  env_extra={"COMPLIAHEAD_TRADEMARK_API_KEY": "k-uspto-1"})[0], 0)
            self.assertEqual(net.call_args.args[1].get("USPTO-API-KEY"), "k-uspto-1")
            self.assertEqual(_cli(self.ws, "trademark-docket", "--candidate", "CompliAhead", "--registry", "USPTO", "--serial", "97123456", "--enable-network",
                                  env_extra={"COMPLIAHEAD_TRADEMARK_API_KEY": "bad\nkey"})[0], 2)
        (empty := self.tmp / "empty.json").write_text("{}", encoding="utf-8")
        for argv, want in ((("--serial", "1"), "SOURCE_REQUIRED"), (("--serial", "97123457", "--fixture-file", str(fx)), "SERIAL_MISMATCH"), (("--serial", "1", "--fixture-file", str(empty)), "NUMBER_MISSING")):
            self.assertIn(want, _cli(self.ws, "trademark-docket", "--candidate", "X", "--registry", "USPTO", *argv)[1]["refusal"])
        doc = {"format": "COMPLIAHEAD-STATUTORY-DELTA-V1", "bundle_sequence": 1, "issued_at": "2026-10-31T00:00:00Z", "signer_key_id": self.pub["key_id"], "deltas": []}
        (bundle := self.tmp / "bundle.json").write_text(json.dumps({**doc, "signature": sign_with_pem(self.ws, self.pem, signing_message(doc))}), encoding="utf-8")
        keys = json.dumps({self.pub["key_id"]: {"qx": self.pub["qx"], "qy": self.pub["qy"]}})
        self.assertEqual(_cli(self.ws, "statutory-delta", "--verify-bundle", str(bundle), "--trusted-keys-json", keys)[1]["staged"], False)
        self.assertEqual(_cli(self.ws, "statutory-delta", "--verify-bundle", str(bundle), "--trusted-keys-json", "{}")[0], 2)
        self.assertEqual(_cli(self.ws, "statutory-delta", "--fetch-url", "https://feed.example.test/d.json", "--trusted-keys-json", keys)[0], 2)
    def test_updater_optical_zk_verify_binder_and_export_html(self) -> None:
        from apps.desktop_shell.updater_verifier import build_latest_json
        (art := self.tmp / "app.tar.gz").write_bytes(b"artifact")
        manifest = build_latest_json("1.2.0", "2026-10-31", "", {"darwin-aarch64": ("https://dl.example.test/app.tar.gz", b"artifact")}, lambda m: sign_with_pem(self.ws, self.pem, m))
        (man := self.tmp / "latest.json").write_text(manifest, encoding="utf-8")
        upd = ["updater-manifest", "--verify", "--manifest", str(man), "--platform", "darwin-aarch64", "--artifact", str(art), "--authority-pub", json.dumps(self.pub)]
        self.assertEqual(_cli(self.ws, *upd, "--current-version", "1.1.0")[1]["status"], "UPDATE_VERIFIED")
        self.assertEqual(_cli(self.ws, *upd, "--current-version", "1.2.0")[0], 2)
        receipt = {"challenge_b64url": "Y2hhbGxlbmdl", "credential_id": "c", "ticket_id": "T-1", "diff_sha256": "0" * 64, "signature_b64url": "c2ln", "selected_code": 42, "dwell_ms": 2000}
        token = _cli(self.ws, "optical-qr", "--encode-receipt", json.dumps(receipt))[1]["token"]
        self.assertEqual(_cli(self.ws, "optical-qr", "--decode-token", token)[1]["receipt"], receipt)
        challenge = {"challenge_b64url": "Y2hhbGxlbmdl", "confirm_candidates": [11, 42, 77], "semantic_target": "git push", "ticket_id": "T-1"}
        self.assertTrue(_cli(self.ws, "optical-qr", "--pairing-qr", json.dumps(challenge))[1]["optical_payload"].startswith("CA1P."))
        self.assertEqual(_cli(self.ws, "optical-qr", "--pairing-qr", json.dumps({**challenge, "confirm_code": 42}))[0], 2)
        secret = base64.urlsafe_b64encode(b"\x07" * 32).decode("ascii").rstrip("=")
        env = _cli(self.ws, "zk-companion", "--seal", json.dumps(receipt), "--secret", secret)[1]["envelope"]
        self.assertEqual(_cli(self.ws, "zk-companion", "--open", json.dumps(env), "--secret", secret)[1]["receipt"], receipt)
        self.assertEqual(_cli(self.ws, "zk-companion", "--open", json.dumps(env), "--secret", secret[:-2] + "AA")[0], 2)
        (pack := self.tmp / "pack.zip").write_bytes(AutopilotOrganizer(self.ws).build_auditor_pack_zip_bytes())
        self.assertEqual(_cli(self.ws, "verify-binder", str(pack))[1]["verification_status"], "UNSIGNED_INTEGRITY_ONLY")
        code, out = _cli(self.ws, "verify-binder", str(pack), "--expected-key-id", self.pub["key_id"])
        self.assertEqual((code, out["integrity_ok"], out["conformity_claimed"]), (2, False, False))
        signer = (dict(self.pub), lambda m: sign_with_pem(self.ws, self.pem, m))
        (spack := self.tmp / "signed_pack.zip").write_bytes(AutopilotOrganizer(self.ws).build_auditor_pack_zip_bytes(authority_signer=signer))
        clean_aud = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.assertEqual(_cli(clean_aud, "verify-binder", str(spack), "--authority-pub", json.dumps(self.pub))[1]["verification_status"], "SIGNED_INTEGRITY_VERIFIED")
        self.assertEqual(_cli(clean_aud, "verify-binder", str(spack), "--authority-pub", json.dumps(self.pub), "--expected-key-id", "f" * 32)[0], 2)
        code, out = _cli(self.ws, "export-auditor-html", "--output", str(self.tmp / "auditor.html"))
        html = (self.tmp / "auditor.html").read_text(encoding="utf-8")
        csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', html).group(1)
        for tag, kind in (("script", "script-src"), ("style", "style-src")):
            body = re.search(rf"<{tag}>(.*?)</{tag}>", html, re.S).group(1)
            digest = "sha256-" + base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode("ascii")
            self.assertTrue(f"{kind} '{digest}'" in csp and out["csp_hashes"][tag] == digest)
        self.assertTrue("connect-src 'none'" in csp and "'self'" not in csp and "unsafe-inline" not in csp and not re.search(r"<(script|link)[^>]+(src|href)=", html))
        self.assertEqual((code, out["sha256"]), (0, hashlib.sha256(html.encode("utf-8")).hexdigest()))
