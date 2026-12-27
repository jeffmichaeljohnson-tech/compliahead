"""V1 Lane 4: offline auditor verifier, binder snapshot/signature, RFC 3161, docket oracles, statutory deltas (injected transports)."""

import hashlib, http.client, io, json, os, random, shutil, sqlite3, stat, struct, subprocess, sys, tempfile, threading  # noqa: E401
import unittest.mock, urllib.request, warnings, zipfile, zlib  # noqa: E401
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [] if str(ROOT) in sys.path else [str(ROOT)]

from apps.autopilot import binder_templates  # noqa: E402
from apps.autopilot.binder_organizer import AutopilotOrganizer  # noqa: E402
from apps.autopilot.binder_verifier import verify_binder_zip  # noqa: E402
from apps.command_center.http_transport import STATIC_ROUTES, create_command_center_http_server  # noqa: E402
from arena.jcs_and_tsa import canonicalize_rfc8785_strict, build_rfc3161_timestamp_query_der, build_synthetic_timestamp_response_der, der_children, der_decode_int, der_read_tlv, verify_rfc3161_timestamp_response_der as verify_tsr  # noqa: E402,E501
from bootstrap.authority_signer import generate_private_pem, public_point_from_pem, sign_with_pem  # noqa: E402
from cloud.rfc3161_tsa_client import Rfc3161TsaClient, TsaClientError  # noqa: E402
from cloud.statutory_delta_feed import StatutoryDeltaError, StatutoryDeltaFetcher, signing_message, verify_and_stage_bundle  # noqa: E402
from cloud.trademark_docket_oracles import DocketOracleError, TrademarkDocketOracle, normalize_docket, parse_docket_payload, screen_candidate_against_dockets  # noqa: E402
from cloud.vendor_compliance_api_ingestor import TokenBucketRateGovernor  # noqa: E402
from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
from engine.p256_verify import p256_key_id  # noqa: E402

STATIC = ROOT / "apps/command_center/static"
OFFLINE_JS = STATIC / "offline_auditor_verifier.js"
NODE = shutil.which("node") or ("/opt/homebrew/bin/node" if Path("/opt/homebrew/bin/node").exists() else None)
BANNER_OK = "Conformity: NOT CLAIMED \u2014 Cryptographic Evidence Integrity Verified; Accredited Human Lead Auditor Attestation Required"
SNAP, MANIFEST, SIG, TSR = "WORM_CHAIN_SNAPSHOT.json", "MANIFEST_SHA256.json", "MANIFEST_SIGNATURE.json", "RFC3161_TIMESTAMP.tsr"
OWNED_PY_CAPS = {"apps/autopilot/binder_templates.py": 350, "apps/autopilot/binder_verifier.py": 350, "apps/command_center/http_transport.py": 380, "arena/jcs_and_tsa.py": 350,
                 "cloud/rfc3161_tsa_client.py": 240, "cloud/trademark_docket_oracles.py": 320, "cloud/statutory_delta_feed.py": 300, "tests/test_v1_lane4_auditor_tsa_and_oracles.py": 380}
NODE_HARNESS = r"""const [js, specPath] = process.argv.slice(1), fs = require("fs"), spec = JSON.parse(fs.readFileSync(specPath, "utf8"));
if (spec.mode === "nosubtle") Object.defineProperty(globalThis, "crypto", { value: { subtle: undefined }, configurable: true });
const v = require(js), out = {};
(async () => { for (const c of spec.cases) out[c.name] = await v.verifyBinderZip(new Uint8Array(fs.readFileSync(c.path)), c.opts || {}); process.stdout.write(JSON.stringify(out)); })()
  .catch((e) => process.stdout.write(JSON.stringify({ harness_error: String(e && e.stack || e) })));"""

def _pick(doc: dict, *keys: str) -> tuple: return tuple(doc.get(k) for k in keys)  # noqa: E704

def _keypair(ws: Path) -> tuple[bytes, dict[str, str]]:
    qx, qy = public_point_from_pem(ws, pem := generate_private_pem(ws))
    return pem, {"alg": "ES256", "qx": qx, "qy": qy, "key_id": p256_key_id(qx, qy), "store": "external"}

def _read(zip_bytes: bytes, name: str) -> bytes: return zipfile.ZipFile(io.BytesIO(zip_bytes)).read(name)  # noqa: E704

def _rewrite(zip_bytes: bytes, changes: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as src, zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as dst:
        for name in src.namelist():  # a change of None drops the entry
            _ = None if (data := changes.get(name, src.read(name))) is None else dst.writestr(name, data)
    return out.getvalue()

def _hidden_local_record(z: bytes, name: str, body: bytes) -> bytes:
    """Insert a stored local record that no central directory entry points at, just before the central directory."""
    cd = struct.unpack_from("<I", z, len(z) - 6)[0]
    rec = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 0, 0, 0, zlib.crc32(body), len(body), len(body), len(name), 0) + name.encode() + body
    return z[:cd] + rec + z[cd:-6] + struct.pack("<IH", cd + len(rec), 0)

def _manifest_with(zip_bytes: bytes, path: str, new_bytes: bytes) -> bytes:
    doc = json.loads(_read(zip_bytes, MANIFEST))
    if path == SNAP:
        doc["worm_snapshot_sha256"] = hashlib.sha256(new_bytes).hexdigest()
    for item in doc.get("binder_deliverables", []):
        if f"audit_binder/{item['filename']}" == path:
            item.update(bytes=len(new_bytes), sha256=hashlib.sha256(new_bytes).hexdigest())
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")

def _set_declared_size(zip_bytes: bytes, name: str, size: int) -> bytes:
    data = bytearray(zip_bytes)
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        struct.pack_into("<I", data, zf.getinfo(name).header_offset + 22, size)
    cd = data.find(b"PK\x01\x02")
    while bytes(data[cd + 46:cd + 46 + len(name)]) != name.encode():
        cd = data.find(b"PK\x01\x02", cd + 4)
    struct.pack_into("<I", data, cd + 24, size)
    return bytes(data)

def _signer(ws: Path, pem: bytes): return lambda msg: sign_with_pem(ws, pem, msg)  # noqa: ANN201,E704

def _node(cases: list[dict], mode: str, workdir: Path) -> dict:
    spec = workdir / f"spec_{mode}_{len(cases)}.json"
    spec.write_text(json.dumps({"mode": mode, "cases": cases}), encoding="utf-8")
    proc = subprocess.run([NODE, "-e", NODE_HARNESS, str(OFFLINE_JS), str(spec)], capture_output=True, text=True, encoding="utf-8", timeout=180, check=False)
    return json.loads(proc.stdout or "{}") if proc.returncode == 0 else {"harness_error": proc.stderr[-2000:]}

class _BinderFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ws, cls.empty = (Path(cls.enterClassContext(tempfile.TemporaryDirectory())) for _ in range(2))
        (cls.ws / "README.md").write_text("# lane4\n", encoding="utf-8")
        PersistentWormLedgerFIM(cls.ws).create_checkpoint()
        cls.org = AutopilotOrganizer(cls.ws)
        cls.summary, (cls.pem, cls.pub) = cls.org.build_full_audit_binder(), _keypair(cls.ws)
        cls.unsigned = cls.org.build_auditor_pack_zip_bytes()
        cls.signed = cls._pack((cls.pub, _signer(cls.ws, cls.pem)), build_synthetic_timestamp_response_der)
        names = zipfile.ZipFile(io.BytesIO(cls.signed)).namelist()
        cls.binder_name, cls.fix_name = (next(n for n in names if n.startswith(p)) for p in ("audit_binder/03_", "auto_fixes/"))
    @classmethod
    def _pack(cls, signer=None, tsa=None) -> bytes:  # noqa: ANN001
        return binder_templates.package_auditor_zip(cls.org.binder_dir, cls.org.fixes_dir, cls.summary, authority_signer=signer, tsa_token_der=tsa)
    @classmethod
    def _mutations(cls) -> dict[str, bytes]:
        s = cls.signed
        tweak = {"binder": cls.binder_name, "fix": cls.fix_name, "snapshot": SNAP}
        hostile = {"hidden": _hidden_local_record(s, cls.binder_name, b'{"note":"hidden"}'), "junk_tsr": _rewrite(s, {TSR: b"not a timestamp token"})}
        return {**{k: _rewrite(s, {n: _read(s, n) + b" "}) for k, n in tweak.items()}, "forged": cls._forged_signed(), "merkle": cls._merkle_forged(), **hostile}
    @classmethod
    def _stripped(cls) -> bytes:
        """Tamper a deliverable, re-record its digest, and drop the signature and timestamp."""
        new_doc = _read(cls.signed, cls.binder_name) + b" "
        return _rewrite(cls.signed, {cls.binder_name: new_doc, MANIFEST: _manifest_with(cls.signed, cls.binder_name, new_doc), SIG: None, TSR: None})
    @classmethod
    def _forged_signed(cls) -> bytes:
        """Tamper a deliverable, re-record its digest, re-sign with an attacker key under the victim's public key."""
        new_doc, (attacker_pem, attacker_pub) = _read(cls.signed, cls.binder_name) + b" ", _keypair(cls.ws)
        manifest, sig_doc = _manifest_with(cls.signed, cls.binder_name, new_doc), json.loads(_read(cls.signed, SIG))
        forged = json.loads(binder_templates.build_manifest_signature(manifest, (attacker_pub, _signer(cls.ws, attacker_pem))))
        sig_doc.update({k: forged[k] for k in ("manifest_sha256", "signature_der_b64")})
        return _rewrite(cls.signed, {cls.binder_name: new_doc, MANIFEST: manifest, SIG: json.dumps(sig_doc).encode()})
    @classmethod
    def _merkle_forged(cls) -> bytes:
        """Edit records_json and recompute chain_hash consistently, leaving merkle_root stale; digests re-recorded, unsigned."""
        snap = json.loads(_read(cls.unsigned, SNAP))
        cp = snap["checkpoints"][0]
        cp["records_json"] = json.dumps({**json.loads(cp["records_json"]), "zz_injected.txt": {"sha256": "0" * 64}}, sort_keys=True, separators=(",", ":"))
        payload = "|".join(str(cp[k]) for k in ("seq_no", "timestamp_ns", "event_type", "prev_chain_hash", "merkle_root", "records_json"))
        cp["chain_hash"] = hashlib.sha256(payload.encode()).hexdigest()
        raw = (json.dumps(snap, sort_keys=True, separators=(",", ":")) + "\n").encode()
        return _rewrite(cls.unsigned, {SNAP: raw, MANIFEST: _manifest_with(cls.unsigned, SNAP, raw)})

class TestBinderSnapshotAndPythonVerifier(_BinderFixture):
    def test_snapshot_keeps_raw_records_json_and_manifest_records_its_digest(self) -> None:
        snap_raw, conn = _read(self.unsigned, SNAP), sqlite3.connect(str(self.ws / ".nomos42_data" / "worm_ledger.sqlite3"))
        self.addCleanup(conn.close)
        stored = [r[0] for r in conn.execute("SELECT records_json FROM worm_fim_checkpoints ORDER BY seq_no")]
        self.assertEqual([c["records_json"] for c in json.loads(snap_raw)["checkpoints"]], stored)
        self.assertEqual(json.loads(_read(self.unsigned, MANIFEST))["worm_snapshot_sha256"], hashlib.sha256(snap_raw).hexdigest())
    def test_unsigned_binder_in_workspace_and_on_a_zero_sqlite_laptop(self) -> None:
        local, laptop = verify_binder_zip(self.unsigned, self.ws), verify_binder_zip(self.unsigned, self.empty)
        self.assertEqual(_pick(local, "integrity_ok", "manifest_authenticated", "snapshot_matches_local_chain_prefix"), (True, False, True), local)
        self.assertFalse((self.empty / ".nomos42_data").exists())
        self.assertEqual(_pick(laptop, "integrity_ok", "conformity_claimed") + _pick(laptop["worm_chain"], "source", "merkle_checked"), (True, False, "EMBEDDED_SNAPSHOT", True), laptop)
        self.assertIn("NOT CLAIMED", laptop["conformity"])
    def test_signed_binder_authenticates_and_allowlists_extra_entries(self) -> None:
        out = verify_binder_zip(self.signed, self.empty)
        self.assertEqual(_pick(out, "integrity_ok", "manifest_authenticated", "unlisted_entries") + _pick(out["rfc3161_timestamp"], "ok", "cms_signature_verified"), (True, True, [], True, False), out)
    def test_tampering_is_caught_by_python(self) -> None:
        results = {label: verify_binder_zip(data, self.empty) for label, data in self._mutations().items()}
        for label, out in results.items():
            with self.subTest(label=label):
                self.assertFalse(out["integrity_ok"], out)
        self.assertEqual(_pick(results["forged"], "digests_ok", "manifest_authenticated"), (True, False))
        self.assertIn("MERKLE_ROOT_MISMATCH", results["merkle"]["worm_chain"]["reason"])
        self.assertEqual((results["hidden"]["error"], results["junk_tsr"]["rfc3161_timestamp"]["ok"]), ("ZIP_LOCAL_RECORDS_NOT_CONTIGUOUS", False))
    def test_stripped_signature_and_hostile_inputs_fail_closed(self) -> None:
        stripped, deep = self._stripped(), _rewrite(self.unsigned, {MANIFEST: b"[" * 100000 + b"]" * 100000})
        self.assertTrue(verify_binder_zip(stripped, self.empty)["integrity_ok"])  # no pinned key: self-consistency only
        pinned = verify_binder_zip(stripped, self.empty, expected_key_id=self.pub["key_id"])
        self.assertEqual((pinned["integrity_ok"], pinned["manifest_signature"]["reason"]), (False, "SIGNATURE_REQUIRED_BY_PINNED_KEY_BUT_ABSENT"))
        self.assertEqual((verify_binder_zip(deep, self.empty)["error"], verify_binder_zip(self.signed, self.empty, expected_key_id="0" * 32)["integrity_ok"]), ("MANIFEST_UNPARSEABLE", False))
    def test_enrolled_anchor_pins_the_signer_and_fails_closed_even_with_a_redirected_data_dir(self) -> None:
        for variant, data, expect in (("mismatch", self.signed, (True, False, False, False)), ("symlink", self.signed, (True, False, False, False)),
                                      ("enrolled", self.signed, (True, True, True, True)), ("enrolled", self._stripped(), (False, None, False, False))):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as tmp:
                anchors, gov = Path(tmp) / ".nomos42_data" / "anchors", Path(tmp) / "governance"
                _ = [d.mkdir(parents=True) for d in (anchors, gov)]
                (gov / "brand_tokens.json").write_text(json.dumps({"data_dir_legacy_fallback": "does_not_exist"}), encoding="utf-8")
                (target := anchors / ("real_pub.json" if variant == "symlink" else "fim_authority_pub.json")).write_text(json.dumps({**self.pub, "key_id": "f" * 32} if variant == "mismatch" else self.pub), encoding="utf-8")
                _ = variant == "symlink" and os.symlink(target, anchors / "fim_authority_pub.json")
                out = verify_binder_zip(data, Path(tmp))
                self.assertEqual(_pick(out["manifest_signature"], "valid", "signer_matches_pinned_key") + _pick(out, "manifest_authenticated", "integrity_ok"), expect, out["manifest_signature"])
    def test_oversized_snapshot_is_omitted_and_recorded(self) -> None:
        with unittest.mock.patch.object(binder_templates, "MAX_WORM_SNAPSHOT_BYTES", 16):
            data = self._pack()
        self.assertNotIn(SNAP, zipfile.ZipFile(io.BytesIO(data)).namelist())
        self.assertEqual(json.loads(_read(data, MANIFEST))["worm_snapshot_omitted_reason"], "WORM_SNAPSHOT_EXCEEDS_24_MIB")

@unittest.skipUnless(NODE, "node is required")
class TestOfflineBrowserVerifierInNode(_BinderFixture):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.work = cls.ws / "zips"
        cls.work.mkdir()
        bomb = io.BytesIO()
        with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as zf:
            _ = [zf.writestr(n, d) for n, d in ((MANIFEST, b"{}"), ("audit_binder/bomb.json", b"\x00" * (33 * 1024 * 1024)))]
        cls.zips = {"valid": cls.signed, "unsigned": cls.unsigned, **cls._mutations(), "honest_bomb": bomb.getvalue()}
        cls.zips.update({"bomb": _set_declared_size(bomb.getvalue(), "audit_binder/bomb.json", 4096), "stripped": cls._stripped()})
        cases = [{"name": n, "path": str(p)} for n, d in cls.zips.items() if (p := cls.work / f"{n}.zip").write_bytes(d)]
        cases += [{"name": n, "path": cases[0]["path"], "opts": {"expectedKeyId": k}} for n, k in (("wrong_key", "0" * 32), ("right_key", cls.pub["key_id"]))]
        cases.append({"name": "stripped_key", "path": str(cls.work / "stripped.zip"), "opts": {"expectedKeyId": cls.pub["key_id"]}})
        cls.results = {mode: _node(cases, mode, cls.work) for mode in ("subtle", "nosubtle")}
    def test_valid_signed_binder_passes_with_and_without_webcrypto(self) -> None:
        for mode, engine in (("subtle", "webcrypto"), ("nosubtle", "pure-js")):
            with self.subTest(mode=mode):
                r = self.results[mode]
                self.assertNotIn("harness_error", r)
                for case, expect in (("valid", (True, True)), ("right_key", (True, True)), ("unsigned", (True, False)), ("stripped", (True, False))):
                    self.assertEqual(_pick(r[case], "integrity_ok", "manifest_authenticated"), expect, r[case])
                self.assertEqual(_pick(r["valid"], "sha256_engine", "conformity_claimed", "conformity"), (engine, False, BANNER_OK))
                self.assertEqual((r["valid"]["worm_chain"]["status"], r["valid"]["rfc3161_timestamp"]["ok"], r["valid"]["rfc3161_timestamp"]["checked_in_browser"]), ("INTACT", True, True))
        self.assertEqual(self.results["nosubtle"]["valid"]["manifest_signature"]["ecdsa_engine"], "pure-js-bigint")
    def test_mutations_forgery_and_deflate_bombs_are_rejected(self) -> None:
        for mode in ("subtle", "nosubtle"):
            r = self.results[mode]
            for case in ("binder", "fix", "snapshot", "forged", "merkle", "wrong_key", "bomb", "honest_bomb", "hidden", "junk_tsr", "stripped_key"):
                with self.subTest(mode=mode, case=case):
                    self.assertFalse(r[case]["integrity_ok"], r[case])
                    self.assertIn("NOT Verified", r[case]["conformity"])
            self.assertFalse(r["binder"]["digests_ok"] or r["fix"]["digests_ok"] or r["snapshot"]["digests_ok"])
            self.assertEqual(next(f for f in r["fix"]["files"] if f["path"] == self.fix_name)["digest_hex_chars_compared"], 16)
            self.assertEqual(_pick(r["forged"], "digests_ok", "manifest_authenticated"), (True, False))
            self.assertIn("MERKLE_ROOT_MISMATCH", r["merkle"]["worm_chain"]["reason"])
            self.assertEqual((r["hidden"]["error"], r["junk_tsr"]["rfc3161_timestamp"]["ok"], r["stripped_key"]["manifest_signature"]["reason"]), ("ZIP_LOCAL_RECORDS_NOT_CONTIGUOUS", False, "SIGNATURE_REQUIRED_BY_PINNED_KEY_BUT_ABSENT"))
            self.assertEqual((r["wrong_key"]["manifest_signature"]["reason"], r["bomb"]["error"], r["honest_bomb"]["error"]), ("SIGNER_KEY_NOT_EXPECTED", "ZIP_ENTRY_INFLATE_LIMIT_EXCEEDED", "ZIP_ENTRY_SIZE_LIMIT_EXCEEDED"))
        self.assertTrue(verify_binder_zip(self.zips["bomb"], self.empty)["error"])
    def test_structural_zip_attacks_are_refused(self) -> None:
        def build(entries: list[tuple[str, int]]) -> bytes:
            buf = io.BytesIO()
            with warnings.catch_warnings(), zipfile.ZipFile(buf, "w") as zf:
                warnings.simplefilter("ignore")
                for name, mode in entries:
                    zi = zipfile.ZipInfo(name)
                    zi.external_attr = mode << 16
                    zf.writestr(zi, b"{}")
            return buf.getvalue()
        cases = {"ZIP_PATH_TRAVERSAL_REJECTED": [("../evil.json", 0o100644)], "ZIP_SYMLINK_REJECTED": [("audit_binder/link", 0o120777)],
                 "ZIP_DUPLICATE_ENTRY_REJECTED": [("a.json", 0o100644)] * 2, "ZIP_TOO_MANY_ENTRIES": [(f"f{i}.json", 0o100644) for i in range(257)]}
        specs = [{"name": c, "path": str(p)} for c, e in cases.items() if (p := self.work / f"{c}.zip").write_bytes(build(e))]
        self.assertEqual({k: v.get("error") for k, v in _node(specs, "subtle", self.work).items()}, {c: c for c in cases})

class TestStaticRoutesAndContracts(unittest.TestCase):
    def test_new_static_routes_serve_200_from_a_live_studio(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv, _ = create_command_center_http_server(port=0, workspace_root=Path(tmp))
            self.addCleanup(srv.server_close)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.shutdown)
            for route in ("/static/CompliAhead_Stage2_Offline_Auditor_Verifier.html", "/static/offline_auditor_verifier.js", "/static/offline_auditor_verifier.css", "/auditor"):
                with self.subTest(route=route), urllib.request.urlopen(f"http://localhost:{srv.server_address[1]}{route}", timeout=30) as res:
                    self.assertEqual((res.status, bool(res.read()), "unsafe-inline" in res.headers.get("Content-Security-Policy", "")), (200, True, False))
        self.assertEqual(STATIC_ROUTES["/static/offline_auditor_verifier.js"][0], "offline_auditor_verifier.js")
    def test_html_and_js_static_invariants(self) -> None:
        for js, extra in ((OFFLINE_JS, ("fetch(", "XMLHttpRequest", "WebSocket", "sendBeacon")), (STATIC / "auditor.js", ())):
            for banned in ("inner" + "HTML", ".style.", "SIMULATED_DEMO_FALLBACK", "bW9jay", "recognized_transcript", *extra):
                self.assertNotIn(banned, js.read_text(encoding="utf-8"), js.name)
        for html in ("CompliAhead_Stage2_Offline_Auditor_Verifier.html", "auditor.html"):
            text = (STATIC / html).read_text(encoding="utf-8").lower()
            self.assertFalse("<style" in text or "style=" in text or "<script>" in text, html)
        page = (STATIC / "CompliAhead_Stage2_Offline_Auditor_Verifier.html").read_text(encoding="utf-8")
        for needle in ("connect-src 'none'", "default-src 'none'", '<script src="offline_auditor_verifier.js"></script>', 'href="offline_auditor_verifier.css"'):
            self.assertIn(needle, page)
        self.assertIn('src="/static/offline_auditor_verifier.js"', (STATIC / "auditor.html").read_text(encoding="utf-8"))
    def test_owned_python_files_respect_caps_transport_and_umask_rules(self) -> None:
        for rel, cap in OWNED_PY_CAPS.items():
            text = (ROOT / rel).read_text(encoding="utf-8")
            with self.subTest(rel=rel):
                self.assertLessEqual(len(text.splitlines()), cap)
                self.assertNotIn("__name__ == " + '"__main__"', text)
                self.assertFalse((ROOT / rel).is_symlink())
                for line in text.splitlines():
                    if "http" + "://" in line:
                        self.assertTrue(rel.startswith("tests/") or "localhost" in line, line)

def _tsq_nonce(tsq: bytes) -> int: return der_decode_int(tsq.__getitem__(slice(*der_children(tsq, *der_read_tlv(tsq, 0, len(tsq))[1:3])[2][1:3])))  # noqa: E704

class TestRfc3161(unittest.TestCase):
    DIGEST = hashlib.sha256(b"manifest").digest()
    URL, PINNED = "https://tsa.example.test/tsr", frozenset({"https://tsa.example.test/tsr"})
    def test_der_response_verifier_cases(self) -> None:
        good = build_synthetic_timestamp_response_der(self.DIGEST, nonce=77, serial=5)
        self.assertTrue(verify_tsr(good, self.DIGEST, expected_nonce=77)["ok"])
        self.assertEqual(len(build_rfc3161_timestamp_query_der(self.DIGEST)), 59)
        tampered = bytes(b ^ (i == good.index(self.DIGEST) + 3) for i, b in enumerate(good))
        bad_cases = {  # label: (tsr, expected digest, expected nonce, reason prefix)
            "imprint": (good, hashlib.sha256(b"other").digest(), None, "TSTINFO_MESSAGE_IMPRINT_MISMATCH"),
            "nonce": (good, self.DIGEST, 78, "TSTINFO_NONCE_MISMATCH"),
            "status": (build_synthetic_timestamp_response_der(self.DIGEST, status=2), self.DIGEST, None, "PKI_STATUS_REJECTED"),
            "truncated": (good[:-5], self.DIGEST, None, "DER_"),
            "trailing": (good + b"\x00", self.DIGEST, None, "TSR_NOT_A_SINGLE_SEQUENCE"),
            "gentime": (build_synthetic_timestamp_response_der(self.DIGEST, gen_time="2026-10-31"), self.DIGEST, None, "TSTINFO_GENTIME_MALFORMED"),
            "oversized": (b"\x30" + b"\x00" * 70000, self.DIGEST, None, "TSR_TOO_LARGE"),
            "tampered_imprint": (tampered, self.DIGEST, None, "TSTINFO_MESSAGE_IMPRINT_MISMATCH"),
            "huge_serial": (build_synthetic_timestamp_response_der(self.DIGEST, serial=1 << 16000), self.DIGEST, None, "DER_INTEGER_MALFORMED"),
            "huge_status": (build_synthetic_timestamp_response_der(self.DIGEST, status=1 << 16000), self.DIGEST, None, "DER_INTEGER_MALFORMED"),
        }
        for label, (tsr, digest, nonce, reason) in bad_cases.items():
            with self.subTest(label=label):
                out = verify_tsr(tsr, digest, expected_nonce=nonce)
                self.assertTrue(not out["ok"] and out["reason"].startswith(reason), out)
        rng = random.Random(3161)
        for pos, val in ((rng.randrange(len(good)), rng.randrange(256)) for _ in range(1500)):
            self.assertIn("ok", verify_tsr(good[:pos] + bytes([val]) + good[pos + 1:], self.DIGEST))
    def test_tsa_client_is_opt_in_pinned_rate_governed_and_verifies_replies(self) -> None:
        def transport(u: str, body: bytes, headers: dict, timeout: float) -> tuple[int, dict, bytes]:
            return 200, {"content-type": "application/timestamp-reply"}, build_synthetic_timestamp_response_der(self.DIGEST, nonce=_tsq_nonce(body))
        self.assertRaisesRegex(TsaClientError, "DISABLED", lambda: Rfc3161TsaClient(pinned_endpoints=self.PINNED, transport=transport).timestamp_digest(self.DIGEST, self.URL))
        self.assertRaisesRegex(TsaClientError, "NOT_HTTPS", lambda: Rfc3161TsaClient(enabled=True, pinned_endpoints=frozenset({"http" + "://tsa.example.test/tsr"})))
        client = Rfc3161TsaClient(enabled=True, pinned_endpoints=self.PINNED, transport=transport, governor=TokenBucketRateGovernor(capacity=2.0, refill_per_sec=0.01), clock=lambda: 100.0)
        self.assertRaisesRegex(TsaClientError, "NOT_PINNED", lambda: client.timestamp_digest(self.DIGEST, "https://other.example.test/tsr"))
        self.assertTrue(client.timestamp_digest(self.DIGEST, self.URL)["verification"]["ok"])
        self.assertTrue(client.binder_token_callable(self.URL)(self.DIGEST))
        self.assertRaisesRegex(TsaClientError, "F36_TOKEN_BUCKET_THROTTLED", lambda: client.timestamp_digest(self.DIGEST, self.URL))
        one = Rfc3161TsaClient(enabled=True, pinned_endpoints=self.PINNED, transport=transport, governor=TokenBucketRateGovernor(capacity=1.0, refill_per_sec=0.0), clock=lambda: 1.0)
        self.assertRaisesRegex(TsaClientError, "TSA_QUERY_INVALID", lambda: one.timestamp_digest(b"short", self.URL))
        self.assertTrue(one.timestamp_digest(self.DIGEST, self.URL)["verification"]["ok"])  # the invalid call spent no token
        broken = Rfc3161TsaClient(enabled=True, pinned_endpoints=self.PINNED, transport=lambda *a: (_ for _ in ()).throw(http.client.IncompleteRead(b"")))
        self.assertRaisesRegex(TsaClientError, "TRANSPORT_FAILED:IncompleteRead", lambda: broken.timestamp_digest(self.DIGEST, self.URL))
        liar = Rfc3161TsaClient(enabled=True, pinned_endpoints=self.PINNED, transport=lambda u, b, h, t: (200, {"content-type": "application/timestamp-reply"}, build_synthetic_timestamp_response_der(self.DIGEST, nonce=1)))
        self.assertRaisesRegex(TsaClientError, "NONCE_MISMATCH", lambda: liar.timestamp_digest(self.DIGEST, self.URL, nonce=2))

USPTO_XML = b"""<?xml version="1.0" encoding="UTF-8"?><ns2:Transaction xmlns:ns2="urn:us:gov:doc:uspto:trademark"><ns2:Trademark>
<ns2:ApplicationNumberText>97123456</ns2:ApplicationNumberText><ns2:MarkVerbalElementText>COMPLIAHEAD</ns2:MarkVerbalElementText>
<ns2:MarkCurrentStatusExternalDescriptionText>LIVE</ns2:MarkCurrentStatusExternalDescriptionText><ns2:EntityName>Example Holdings LLC</ns2:EntityName>
<ns2:ClassNumber>009</ns2:ClassNumber><ns2:ClassNumber>042</ns2:ClassNumber></ns2:Trademark></ns2:Transaction>"""
EUIPO_JSON = json.dumps({"applicationNumber": "018765432", "wordMarkSpecification": {"verbalElement": "Zephyr Grid"}, "status": "REGISTERED", "niceClasses": [9]}).encode()

class TestTrademarkDocketOracles(unittest.TestCase):
    def _oracle(self, registry: str, body: bytes, ctype: str, **kw) -> TrademarkDocketOracle:  # noqa: ANN003
        return TrademarkDocketOracle(registry, enabled=True, transport=lambda u, h, t: (200, {"content-type": ctype}, body), clock=lambda: 50.0, **kw)
    def test_uspto_xml_and_euipo_json_normalize_to_candidate_conflicts(self) -> None:
        us = self._oracle("USPTO", USPTO_XML, "application/xml").fetch_docket("97123456", "CompliAhead")
        self.assertEqual((us["docket"]["application_number"], us["docket"]["nice_classes"]), ("97123456", ["9", "42"]))
        self.assertEqual(_pick(us["candidate_conflicts"][0], "code", "severity", "conflicted_mark", "legal_conclusion"), ("F10_REGISTRY_DOCKET_CANDIDATE_CONFLICT", "HIGH", "COMPLIAHEAD", False))
        self.assertTrue(us["docket"]["source_url"].startswith("https://tsdrapi.uspto.gov/"))
        eu = self._oracle("EUIPO", EUIPO_JSON, "application/json").fetch_docket("018765432", "Unrelated Brandname")
        self.assertEqual((eu["docket"]["mark"], eu["candidate_conflicts"]), ("Zephyr Grid", []))
    def test_opt_in_https_allowlist_dtd_refusal_and_f36_rate_limit(self) -> None:
        self.assertRaisesRegex(DocketOracleError, "DISABLED", lambda: TrademarkDocketOracle("USPTO", transport=lambda u, h, t: (200, {}, b"{}")).fetch_docket("1", "x"))
        for template in ("http" + "://tsdrapi.uspto.gov/{serial}", "https://tsdrapi.uspto.gov.evil.test/{serial}"):
            self.assertRaises(DocketOracleError, lambda: TrademarkDocketOracle("USPTO", url_template=template))
        self.assertRaisesRegex(DocketOracleError, "JSON_UNPARSEABLE", lambda: parse_docket_payload(b"[" * 100000 + b"]" * 100000))
        self.assertEqual(normalize_docket("USPTO", parse_docket_payload(json.dumps({"ClassNumber": ["\u00b2", "\uff10\uff19", "009"]}).encode()), "x", "u")["docket"]["nice_classes"], ["9"])
        self.assertRaisesRegex(DocketOracleError, "SERIAL_INVALID", lambda: self._oracle("USPTO", USPTO_XML, "application/xml").fetch_docket("12/../34", "x"))
        self.assertRaisesRegex(DocketOracleError, "DTD_REFUSED", lambda: parse_docket_payload(b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>'))
        oracle = self._oracle("USPTO", USPTO_XML, "application/xml", governor=TokenBucketRateGovernor(capacity=2.0, refill_per_sec=0.01))
        report = screen_candidate_against_dockets([oracle], "CompliAhead", {"USPTO": ["97123456", "97123457", "97123458"]})
        self.assertEqual((len(report["dockets"]), report["legal_conclusion"]), (2, False))
        self.assertIn("F36_TOKEN_BUCKET_THROTTLED", report["errors"][0]["error"])

class TestStatutoryDeltaFeed(unittest.TestCase):
    def setUp(self) -> None:
        self.ws = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.pem, pub = _keypair(self.ws)
        self.key_id, self.trusted = pub["key_id"], {pub["key_id"]: {"qx": pub["qx"], "qy": pub["qy"]}}
    def _bundle(self, seq: int, pem: bytes | None = None, **extra) -> bytes:  # noqa: ANN003
        doc = {"format": "COMPLIAHEAD-STATUTORY-DELTA-V1", "bundle_sequence": seq, "issued_at": "2026-10-31T00:00:00Z", "signer_key_id": self.key_id, **extra}
        doc["deltas"] = [{"id": f"EU-AI-ACT-{seq}", "change": "guidance update"}]
        doc["signature"] = sign_with_pem(self.ws, pem or self.pem, signing_message(doc))
        return json.dumps(doc).encode()
    def test_verify_stage_and_rollback_rejection(self) -> None:
        staged = self.ws / verify_and_stage_bundle(self._bundle(1), self.ws, self.trusted)["staged_path"]
        if sys.platform != "win32": self.assertEqual((stat.S_IMODE(os.lstat(staged).st_mode), stat.S_IMODE(os.lstat(staged.parent).st_mode)), (0o600, 0o700))
        self.assertRaisesRegex(StatutoryDeltaError, "SEQUENCE_INVALID", lambda: verify_and_stage_bundle(self._bundle(0), self.ws, self.trusted))
        self.assertRaisesRegex(StatutoryDeltaError, "ROLLBACK_REJECTED", lambda: verify_and_stage_bundle(self._bundle(1), self.ws, self.trusted))
        self.assertEqual(verify_and_stage_bundle(self._bundle(3), self.ws, self.trusted)["bundle_sequence"], 3)
        self.assertEqual(staged.read_bytes(), canonicalize_rfc8785_strict(json.loads(staged.read_bytes())).encode())  # staged as signed (JCS)
        (staged.parent / "CURRENT_SEQUENCE.json").unlink()  # staged files remain the rollback floor
        self.assertRaisesRegex(StatutoryDeltaError, "ROLLBACK_REJECTED:2<=3", lambda: verify_and_stage_bundle(self._bundle(2), self.ws, self.trusted))
    def test_tampered_unpinned_duplicate_and_symlinked_bundles_fail_closed(self) -> None:
        doc, (other_pem, _) = json.loads(self._bundle(2)), _keypair(self.ws)
        doc["deltas"][0]["change"] = "altered"
        cases = [("SIGNATURE_INVALID", json.dumps(doc).encode(), self.trusted), ("SIGNATURE_INVALID", self._bundle(2, pem=other_pem), self.trusted),
                 ("SIGNER_NOT_PINNED", self._bundle(2, signer_key_id="0" * 32), self.trusted), ("NOT_PINNED", self._bundle(2), {}),
                 ("DUPLICATE_JSON_KEY", b'{"format": "a", "format": "b"}', self.trusted)]
        for reason, raw, trusted in cases:
            with self.subTest(reason=reason), self.assertRaisesRegex(StatutoryDeltaError, reason):
                verify_and_stage_bundle(raw, self.ws, trusted)
        with tempfile.TemporaryDirectory() as elsewhere:
            shutil.rmtree(self.ws / ".nomos42_data" / "statutory_deltas", ignore_errors=True)  # earlier rejections created it under the lock
            os.symlink(elsewhere, link := self.ws / ".nomos42_data" / "statutory_deltas")
            self.addCleanup(os.unlink, link)
            self.assertRaisesRegex(StatutoryDeltaError, "NOT_A_DIRECTORY", lambda: verify_and_stage_bundle(self._bundle(2), self.ws, self.trusted))
            self.assertEqual(os.listdir(elsewhere), [])
    def test_fetcher_is_opt_in_https_only_and_stages_through_the_verifier(self) -> None:
        self.assertRaisesRegex(StatutoryDeltaError, "NOT_HTTPS", lambda: StatutoryDeltaFetcher("http" + "://feed.example.test/delta.json", self.trusted, enabled=True))
        fetcher = StatutoryDeltaFetcher("https://feed.example.test/delta.json", self.trusted, transport=lambda u, h, t, raw=self._bundle(4): (200, {}, raw), clock=lambda: 10.0)
        self.assertRaisesRegex(StatutoryDeltaError, "DISABLED", lambda: fetcher.fetch_and_stage(self.ws))
        fetcher.enabled = True
        self.assertEqual(fetcher.fetch_and_stage(self.ws)["bundle_sequence"], 4)
        self.assertRaisesRegex(StatutoryDeltaError, "ROLLBACK_REJECTED", lambda: fetcher.fetch_and_stage(self.ws))
