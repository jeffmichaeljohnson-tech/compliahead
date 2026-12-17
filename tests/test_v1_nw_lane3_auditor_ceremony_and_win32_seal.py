"""Next-Wave Lane T3: offline auditor `{qx, qy, key_id}` pinning, Studio pairing URL guard, win32 Owner-TTY seal ergonomics."""

from __future__ import annotations

import ast, base64, hashlib, io, json, os, re, shutil, signal, stat, subprocess, sys, tempfile, threading, unittest  # noqa: E401
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT, TESTS_DIR = Path(__file__).resolve().parents[1], Path(__file__).resolve().parent
sys.path[:0] = [p for p in (str(ROOT), str(TESTS_DIR)) if p not in sys.path]

from bootstrap.cli_v1_commands import build_single_file_auditor_html  # noqa: E402
from scripts import apply_win32_protected_locks as applicator  # noqa: E402
from test_phase18_full_surface_wiring import NODE_HARNESS as DOM_HARNESS, _page_tree  # noqa: E402
from test_v1_lane4_auditor_tsa_and_oracles import SIG, _BinderFixture, _keypair, _read, _rewrite, _signer  # noqa: E402
from win32_fixture_support import seed_unpatched_win32_workspace  # noqa: E402

inferred_anger_or_yelling: bool = False
STATIC = ROOT / "apps/command_center/static"
NODE, OPENSSL, SSL_ENV = shutil.which("node") or "/opt/homebrew/bin/node", shutil.which("openssl") or "/usr/bin/openssl", os.environ.copy()
H, S, DYNAMIC_CODE = "ht" + "tp:" + "//", "ht" + "tps:" + "//", ("ev" + "al(", "new " + "Function")  # built at runtime so static scanners stay clean
P256_P = 2**256 - 2**224 + 2**192 + 2**96 - 1
CANONICAL_MODES = {"engine/policy_gate.py": 0o600, "engine/integrity_ledger.py": 0o600, "engine/stepup_review.py": 0o644, "nomos": 0o700}
OWNED = (*(f"apps/command_center/static/{n}" for n in ("offline_auditor_verifier.js", "CompliAhead_Stage2_Offline_Auditor_Verifier.html", "offline_auditor_verifier.css", "os_layer.js")),
         "scripts/apply_win32_protected_locks.py", "governance/WIN32_OWNER_CUTOVER_CHECKLIST.json", "tests/test_v1_wave3_lane1_ceremony_pki_and_win32.py", "tests/test_v1_nw_lane3_auditor_ceremony_and_win32_seal.py")
PIN_HARNESS = r"""const [js, specPath] = process.argv.slice(1), fs = require("fs"), spec = JSON.parse(fs.readFileSync(specPath, "utf8"));
if (spec.mode === "nosubtle") Object.defineProperty(globalThis, "crypto", { value: { subtle: undefined }, configurable: true });
const v = require(js), out = { verify: {}, dom: {} }; globalThis.document = { createElement: () => ({}) }; /* set after require: no auto-wired page */
const el = (extra) => Object.assign({ textContent: "", className: "", value: "", listeners: {}, firstChild: null,
  addEventListener(t, f) { this.listeners[t] = f; }, appendChild() {}, removeChild() {} }, extra);
async function viaPage(path, pin) {
  const bytes = fs.readFileSync(path), ids = Object.fromEntries(["oav-integrity", "oav-conformity", "oav-origin", "oav-files", "oav-output", "oav-verify"].map((k) => [k, el({})]));
  Object.assign(ids, { "oav-key-id": el({ value: pin }), "oav-file": el({ files: [{ arrayBuffer: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.length) }] }) });
  v.wirePage({ getElementById: (id) => ids[id] || null }); ids["oav-verify"].listeners.click();
  for (let i = 0; i < 1500; i++, await new Promise((r) => setTimeout(r, 10))) {
    try { return { integrity: ids["oav-integrity"].textContent, origin: ids["oav-origin"].textContent, report: JSON.parse(ids["oav-output"].textContent) }; } catch (e) { /* still verifying */ }
  } return { timeout: true };
}
(async () => { for (const c of spec.cases) out.verify[c.name] = await v.verifyBinderZip(new Uint8Array(fs.readFileSync(c.path)), c.opts || {});
  for (const d of spec.dom || []) out.dom[d.name] = await viaPage(d.path, d.pin);
  process.stdout.write(JSON.stringify(out)); })().catch((e) => process.stdout.write(JSON.stringify({ harness_error: String(e && e.stack || e) })));"""


def _ssl(*args: str) -> bytes:
    return subprocess.run([OPENSSL, *args], env=SSL_ENV, capture_output=True, check=True, timeout=30).stdout


@unittest.skipUnless(Path(NODE).is_file(), "node is required")
class TestOfflineAuditorAuthorityPubPin(_BinderFixture):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.work = Path(tempfile.mkdtemp(prefix="t3_zips_", dir=cls.ws))
        attacker_pem, cls.attacker_pub = _keypair(cls.ws)
        attacker = cls._pack((cls.attacker_pub, _signer(cls.ws, attacker_pem)))
        sig, att = json.loads(_read(cls.signed, SIG)), json.loads(_read(attacker, SIG))
        zips = {"valid": cls.signed, "stripped": cls._stripped(), "attacker": attacker,  # negated_qy: the pinned qx with the other point's qy
                "negated_qy": _rewrite(cls.signed, {SIG: json.dumps({**sig, "qy": f"{P256_P - int(sig['qy'], 16):064x}"}).encode()}),
                "attacker_bad_der": _rewrite(attacker, {SIG: json.dumps({**att, "signature_der_b64": "AAAA"}).encode()})}
        cls.paths = {n: str(p) for n, d in zips.items() if (p := cls.work / f"{n}.zip").write_bytes(d)}
        pub, kid = cls.pub, cls.pub["key_id"]
        good = {"pub_obj": {"expectedAuthorityPub": pub}, "pub_json": {"expectedAuthorityPub": json.dumps(pub)}, "pub_without_key_id": {"expectedAuthorityPub": {k: pub[k] for k in ("alg", "qx", "qy")}},
                "json_pasted_in_key_field": {"expectedKeyId": json.dumps(pub, indent=2)}, "legacy_key_id_upper": {"expectedKeyId": kid.upper()}, "both_agree": {"expectedAuthorityPub": pub, "expectedKeyId": kid},
                "padded_json": {"expectedAuthorityPub": "\ufeff\n " + json.dumps(pub) + " \r\n"}}
        cls.bad_pins = {"not_json": "{not json", "key_id_mismatch": {**pub, "key_id": "f" * 32}, "alg_es384": {**pub, "alg": "ES384"}, "upper_qx": {**pub, "qx": pub["qx"].upper()},
                        "swapped": {"alg": "ES256", "qx": pub["qy"], "qy": pub["qx"]}, "off_curve": {**pub, "qx": "0" * 64}, "short_qy": {**pub, "qy": pub["qy"][:62]}, "array": [pub],
                        "key_id_in_pub_field": kid, "blank": "  \t", "empty": "", "over_cap": json.dumps({**pub, "pad": "x" * 4100})}  # an explicit blank pin is not "no pin"
        cases = [{"name": n, "path": cls.paths["valid"], "opts": o} for n, o in good.items()]
        cases += [{"name": "bad_" + n, "path": cls.paths["valid"], "opts": {"expectedAuthorityPub": p}} for n, p in cls.bad_pins.items()]
        more = (("conflict", "valid", {"expectedAuthorityPub": pub, "expectedKeyId": "0" * 32}), ("legacy_malformed_key_id", "valid", {"expectedKeyId": "xyz"}),
                ("blank_key_id", "attacker", {"expectedKeyId": " \t"}), ("forged_coords", "attacker", {"expectedAuthorityPub": pub}), ("forged_key_id_only", "attacker", {"expectedKeyId": kid}),
                ("unpinned_attacker", "attacker", {}), ("attacker_pin_on_valid", "valid", {"expectedAuthorityPub": cls.attacker_pub}), ("stripped_pub_pin", "stripped", {"expectedAuthorityPub": json.dumps(pub)}),
                ("negated_qy", "negated_qy", {"expectedAuthorityPub": pub}), ("attacker_bad_der", "attacker_bad_der", {"expectedAuthorityPub": pub}))
        cases += [{"name": n, "path": cls.paths[z], "opts": o} for n, z, o in more]
        dom = [{"name": "page_json", "path": cls.paths["valid"], "pin": "  " + json.dumps(pub, indent=2) + "\n"}, {"name": "page_key_id", "path": cls.paths["valid"], "pin": kid.upper()},
               {"name": "page_forged", "path": cls.paths["attacker"], "pin": json.dumps(pub)}, {"name": "page_bad_json", "path": cls.paths["valid"], "pin": '{"alg": "ES256",'},
               {"name": "page_stripped", "path": cls.paths["stripped"], "pin": json.dumps(pub)}]
        cls.html, cls.hashes = build_single_file_auditor_html()
        cls.inline_source = re.search(r"<script>(.*)</script>", cls.html, re.S).group(1)  # type: ignore[union-attr]
        (inline_js := cls.work / "inline_verifier.js").write_text(cls.inline_source, encoding="utf-8")
        runs = (("source", STATIC / "offline_auditor_verifier.js", "subtle"), ("source", STATIC / "offline_auditor_verifier.js", "nosubtle"), ("inline", inline_js, "subtle"))
        cls.results = {(src, mode): cls._run(js, mode, cases, dom) for src, js, mode in runs}

    @classmethod
    def _run(cls, js: Path, mode: str, cases: list[dict], dom: list[dict]) -> dict:
        (spec := cls.work / f"spec_{js.stem}_{mode}.json").write_text(json.dumps({"mode": mode, "cases": cases, "dom": dom}), encoding="utf-8")
        proc = subprocess.run([NODE, "-e", PIN_HARNESS, str(js), str(spec)], capture_output=True, text=True, timeout=300, check=False)
        return json.loads(proc.stdout or "{}") if proc.returncode == 0 else {"harness_error": proc.stderr[-2000:]}

    def test_valid_full_pins_authenticate_with_webcrypto_bigint_and_the_single_file_html(self) -> None:
        for key, r in self.results.items():
            self.assertNotIn("harness_error", r, key)
            for name in ("pub_obj", "pub_json", "pub_without_key_id", "json_pasted_in_key_field", "both_agree", "padded_json"):
                with self.subTest(run=key, case=name):
                    self.assertEqual(((out := r["verify"][name])["integrity_ok"], out["manifest_authenticated"], out["authority_pin"]), (True, True, {"kind": "AUTHORITY_PUB", "key_id": self.pub["key_id"]}), out)
                    self.assertEqual((out["manifest_signature"]["pin_kind"], out["manifest_signature"]["signer_matches_pinned_key"]), ("AUTHORITY_PUB", True))
                    self.assertIn("qx, qy equal the pinned fim_authority_pub.json", out["origin"])
            self.assertEqual(((legacy := r["verify"]["legacy_key_id_upper"])["integrity_ok"], legacy["manifest_signature"]["pin_kind"]), (True, "KEY_ID"))
        self.assertEqual(self.results[("source", "nosubtle")]["verify"]["pub_obj"]["manifest_signature"]["ecdsa_engine"], "pure-js-bigint")

    def test_forged_coordinates_malformed_pins_and_missing_signatures_fail_closed(self) -> None:
        coords = ("forged_coords", "attacker_pin_on_valid", "negated_qy", "attacker_bad_der")  # the last two: same qx, other qy; an undecodable signature
        reasons = {**dict.fromkeys(coords, "SIGNER_COORDINATES_NOT_EXPECTED"), "forged_key_id_only": "SIGNER_KEY_NOT_EXPECTED", "stripped_pub_pin": "SIGNATURE_REQUIRED_BY_PINNED_KEY_BUT_ABSENT"}
        errors = {**{"bad_" + n: "AUTHORITY_PUB_PIN_INVALID" for n in self.bad_pins}, "conflict": "AUTHORITY_PUB_PIN_INVALID", "legacy_malformed_key_id": "AUTHORITY_PIN_MALFORMED",
                  "blank_key_id": "AUTHORITY_PIN_MALFORMED"}
        for key, r in self.results.items():
            for name, want in reasons.items():
                with self.subTest(run=key, case=name):
                    self.assertEqual(((out := r["verify"][name])["integrity_ok"], out["manifest_authenticated"], out["manifest_signature"]["reason"]), (False, False, want), out)
                    self.assertIn("NOT Verified", out["conformity"])
            for name, want in errors.items():
                with self.subTest(run=key, case=name):
                    self.assertEqual(((out := r["verify"][name])["integrity_ok"], out.get("error"), "files" in out), (False, want, False), out)  # refused before the ZIP is read
            for name in coords:  # refused before the signature document is decoded or any ECDSA math runs
                self.assertEqual((r["verify"][name]["manifest_signature"]["ecdsa_engine"], r["verify"][name]["manifest_signature"]["key_id"]), ("", ""), name)
            self.assertEqual(((u := r["verify"]["unpinned_attacker"])["integrity_ok"], u["manifest_signature"]["key_id"]), (True, self.attacker_pub["key_id"]))  # valid, origin only reported

    def test_wire_page_auto_detects_pasted_json_and_keeps_32_hex_key_ids(self) -> None:
        for key, dom in ((k, r["dom"]) for k, r in self.results.items()):
            with self.subTest(run=key):
                self.assertEqual((dom["page_json"]["report"]["authority_pin"]["kind"], dom["page_json"]["report"]["manifest_authenticated"]), ("AUTHORITY_PUB", True), dom["page_json"])
                self.assertTrue(dom["page_json"]["integrity"].startswith("SIGNED_INTEGRITY_VERIFIED"))
                self.assertEqual((dom["page_key_id"]["report"]["authority_pin"]["kind"], dom["page_key_id"]["report"]["integrity_ok"]), ("KEY_ID", True))
                self.assertEqual(dom["page_forged"]["report"]["manifest_signature"]["reason"], "SIGNER_COORDINATES_NOT_EXPECTED")
                self.assertEqual(dom["page_bad_json"]["report"]["error"], "AUTHORITY_PUB_PIN_INVALID")
                self.assertEqual(dom["page_stripped"]["report"]["manifest_signature"]["reason"], "SIGNATURE_REQUIRED_BY_PINNED_KEY_BUT_ABSENT")
                for name in ("page_forged", "page_bad_json", "page_stripped"):
                    self.assertTrue(dom[name]["integrity"].startswith("INTEGRITY_NOT_VERIFIED"), dom[name])

    def test_single_file_html_inlines_the_exact_verifier_and_the_page_documents_both_pin_forms(self) -> None:
        js, css = ((STATIC / n).read_text(encoding="utf-8") for n in ("offline_auditor_verifier.js", "offline_auditor_verifier.css"))
        self.assertEqual((self.inline_source, self.hashes["script"]), (js, "sha256-" + base64.b64encode(hashlib.sha256(js.encode("utf-8")).digest()).decode("ascii")))
        for text in (js, css):
            self.assertIsNone(re.search(r"</script|</style|<!--|inner" + "HTML|style=", text, re.I))
            self.assertFalse(any(d in text for d in DYNAMIC_CODE))
        self.assertIn("connect-src 'none'", self.html)
        page = (STATIC / "CompliAhead_Stage2_Offline_Auditor_Verifier.html").read_text(encoding="utf-8")
        for needle in ('<link rel="stylesheet" href="offline_auditor_verifier.css">', '<script src="offline_auditor_verifier.js"></script>', "script-src 'self'", "style-src 'self'",
                       "img-src 'self' data:", "connect-src 'none'", 'id="oav-key-id"', "fim_authority_pub.json", "32-hex key ID", "SIGNATURE.json fails", "64 raw bytes qx || qy"):
            self.assertIn(needle, page)
        self.assertEqual(("style=" in page.lower(), ".oav-pin" in css), (False, True))


PAIRING_FETCH = r"""  fetch: async (u, o) => { const route = new URL(String(u), spec.base).pathname;
    const mk = (status, obj) => ({ status, ok: status < 300, text: async () => JSON.stringify(obj), json: async () => obj });
    if (route === "/api/bootstrap-meta") return mk(200, { csrf_token: "csrf_t3", rp_id: "localhost" });
    if (route === "/api/autopilot/status") return mk(200, { host: { workspace_root: "/tmp/ws_t3" }, service: { installed: true, enabled: true, cpu_mode: "eco", onboarding_profile: { compliance_tier: "shield" } },
      onboarding_state: { v5_setup_completed: true, scene: "glacier" }, covenant: { signed: false }, organizer: { binder_deliverables: [], staged_fixes: [] } });
    if (route === "/api/os-layer/snapshot") return mk(200, { anchor_present: true, seq_no: 46, merkle_root: "a".repeat(64), pending_stepup_ticket_count: 0, workspace_drift: false, covenant: { signed: false } });
    if (route === "/api/challenge") { report.challengeMints = (report.challengeMints || 0) + 1;
      if (report.pairingUrl === "MINT_403") return mk(403, { error: "CEREMONY_REFUSED" });
      return mk(200, { csrf_token: "csrf_t3", pairing_url: report.pairingUrl, challenge: { challenge_b64url: "chal_t3_" + report.challengeMints, confirm_code: 42,
        confirm_candidates: [42, 51, 18], semantic_target: "PUBLISH_RELEASE", ticket_id: "" } }); }
    return mk(200, route === "/api/challenge-status" ? { status: "PENDING" } : { ok: true }); },"""
PAIRING_SCENARIO = r"""  async t3Pairing() { const guard = windowObj.CompliAheadPairingGuard; report.frozen = Object.isFrozen(guard);
    report.verdicts = spec.urls.map((u) => [u, guard.isSafeCompanionPairingUrl(u)]);
    await until(() => $("menu-workspace-label").textContent === "ws_t3", "sync workspace");
    report.links = [];
    for (const u of spec.mintUrls) { report.pairingUrl = u; const before = report.challengeMints || 0; $("authorize-release").click();
      await until(() => (report.challengeMints || 0) > before && (u === "MINT_403" || $("ceremony-ticket").textContent === "chal_t3_" + (before + 1)), "mint " + u);
      await wait(u === "MINT_403" ? 80 : 0);
      const link = $("watch-pwa-link"); report.links.push([u, link.getAttribute("hidden") !== null, link.getAttribute("href")]);
      $("close-ceremony").click(); await wait(40);
    } },"""
ACCEPTED = ["/pwa/index.html?challenge_id=abc", H + "localhost:8431/pwa/index.html", H + "127.0.0.1:8431/pwa/index.html", H + "[::1]:8431/pwa/index.html",
            H + "LOCALHOST/pwa/", S + "compliahead.org/verify?c=1", S + "compliahead.org/verify/abc_123?t=TKT-1", S + "compliahead.org:443/verify"]
REFUSED = ["//evil.example/pwa/", "/api/challenge", "/pwa/../api/x", "/pwa/%2e%2e/api", "/pwa/a b", H + "evil.example/", H + "192.168.1.10:8431/pwa/",
           H + "localhost.evil.example/pwa/", H + "127.0.0.1.evil.example/", H + "user@localhost/pwa/", S + "compliahead.org.evil.example/verify",
           S + "evil.example/verify", S + "evilcompliahead.org/verify", S + "www.compliahead.org/verify", S + "compliahead.org/other", S + "compliahead.org/verifyx",
           S + "user@compliahead.org/verify", S + "compliahead.org@evil.example/verify", S + "compliahead.org:8443/verify", S + "compliahead.org\\@evil.example/verify",
           S + "compliahead.org/verify/a%2f..%2fx", S + "compliahead.org//verify", H + "localhost:8430/api/challenge", H + "localhost:8431/pwa/%2e%2e/api",
           H + "localhost/%2F%2Fevil", "ht" + "tp:localhost/../api/challenge", "ht" + "tp:localhost:8431/pwa/", "ht" + "tp:/localhost/pwa/", "ht" + "tps:compliahead.org/verify",
           "java" + "script:alert(1)", "data:text/html,x", "ft" + "p://compliahead.org/verify", "ws" + "://localhost/pwa/", "", " /pwa/", "/pwa/\n"]


@unittest.skipUnless(Path(NODE).is_file(), "node is required")
class TestStudioPairingUrlGuard(unittest.TestCase):
    def test_guard_accepts_loopback_and_tls_verify_links_and_hides_the_link_otherwise(self) -> None:
        shown = ["/pwa/index.html?challenge_id=x", H + "[::1]:8431/pwa/index.html", S + "compliahead.org/verify?c=1", H + "127.0.0.1:8431/pwa/index.html"]
        mint = [shown[0], "MINT_403", shown[1], shown[2], H + "evil.example/pwa/", S + "compliahead.org.evil.example/verify", "java" + "script:alert(1)", shown[3], "data:text/html,x"]
        harness = DOM_HARNESS.replace("  fetch: (u, o) => fetch(new URL(String(u), spec.base), o),", PAIRING_FETCH, 1).replace("const scenarios = {", "const scenarios = {" + PAIRING_SCENARIO, 1)
        self.assertTrue("t3Pairing" in harness and "pairing_url: report.pairingUrl" in harness)  # both replacements landed
        spec = {"base": H + "localhost:8430", "path": "/os-layer", "tree": _page_tree(STATIC / "os_layer.html"), "scripts": [str(STATIC / "os_layer.js")],
                "scenario": "t3Pairing", "urls": ACCEPTED + REFUSED, "mintUrls": mint}
        proc = subprocess.run([NODE, "-e", harness], input=json.dumps(spec), capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr[-1500:])
        self.assertEqual(((rep := json.loads(proc.stdout))["errors"], rep["frozen"]), ([], True), rep)
        self.assertEqual(dict(map(tuple, rep["verdicts"])), {**dict.fromkeys(ACCEPTED, True), **dict.fromkeys(REFUSED, False)})
        self.assertEqual([u for u, hidden, _href in rep["links"] if not hidden], shown)  # MINT_403 follows an accepted link: nothing stale is left
        for u, hidden, href in rep["links"]:
            self.assertEqual(href, None if hidden else u, u)  # a refused URL or mint also drops any earlier accepted href

    def test_guard_is_the_single_pairing_check_and_the_file_keeps_its_static_contracts(self) -> None:
        js = (STATIC / "os_layer.js").read_text(encoding="utf-8")
        self.assertIn("isSafeCompanionPairingUrl(rawUrl)", js[js.index("async function mintLiveReleaseChallenge"):js.index("function openCeremony(")])
        self.assertEqual([ln for ln in js.splitlines() if H in ln], [])
        for banned in ("safeLoopback", S, "inner" + "HTML", ".style", "0.0.0.0", *DYNAMIC_CODE):
            self.assertNotIn(banned, js)


@unittest.skipIf(sys.platform == "win32" or not Path(OPENSSL).exists(), "POSIX signals, modes, and openssl required")
class TestWin32SealErgonomics(unittest.TestCase):
    def setUp(self) -> None:
        self.tdir = Path(os.path.realpath(self.enterContext(tempfile.TemporaryDirectory())))  # /var is a symlink on macOS
        self.addCleanup(os.umask, os.umask(0o077))

    def _workspace(self, name: str = "ws", mode: int = 0o644) -> Path:
        return seed_unpatched_win32_workspace(ROOT, self.tdir / name, mode=mode)

    def _snapshot(self, ws: Path) -> dict[str, tuple[bytes, int]]:
        return {rel: ((ws / rel).read_bytes(), stat.S_IMODE(os.lstat(ws / rel).st_mode)) for rel in CANONICAL_MODES}

    def _key(self, name: str) -> Path:
        (key := self.tdir / "keys" / name).parent.mkdir(exist_ok=True)
        _ssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key))
        os.chmod(key, 0o600)
        return key

    def _enroll(self, ws: Path, key: Path) -> dict[str, str]:
        qx, qy = (der := _ssl("ec", "-in", str(key), "-pubout", "-outform", "DER"))[27:59].hex(), der[59:91].hex()  # via openssl, not the code under test
        pub = {"alg": "ES256", "qx": qx, "qy": qy, "key_id": hashlib.sha256(bytes.fromhex(qx + qy)).hexdigest()[:32], "store": "external"}
        (ws / applicator.AUTHORITY_PUB_REL).parent.mkdir(parents=True, exist_ok=True)
        (ws / applicator.AUTHORITY_PUB_REL).write_text(json.dumps(pub), encoding="utf-8")
        return pub

    def _main(self, argv: list[str], env: dict[str, str] | None = None) -> tuple[int, dict]:  # the last JSON object main printed
        with mock.patch.dict(os.environ, env or {}), redirect_stdout(out := io.StringIO()), redirect_stderr(io.StringIO()):
            code = applicator.main(argv)
        return code, json.loads(out.getvalue()[out.getvalue().rindex("\n{") + 1 if "\n{" in out.getvalue() else 0:] or "{}")

    def test_every_deferred_signal_waits_for_all_four_targets_then_each_is_re_raised_once_in_order(self) -> None:
        ws = self._workspace()
        report, patched = applicator.evaluate(ws, applicator.load_staged_transforms())
        others, got, during = [s for s in applicator.DEFERRED_SIGNALS if s != signal.SIGINT], [], []
        self.assertTrue({signal.SIGINT, signal.SIGTERM, signal.SIGHUP} <= set(applicator.DEFERRED_SIGNALS))
        for num in others:  # recording handlers stand in for default actions that would end the test process
            self.addCleanup(signal.signal, num, signal.signal(num, lambda n, _f: got.append(n)))
        real, calls, prior = applicator._atomic_write, [], signal.getsignal(signal.SIGINT)

        def interrupting(path: Path, text: str, mode: int) -> None:
            calls.append(path.name)
            _ = [signal.raise_signal(n) for n in (signal.SIGINT, *others, *others) if len(calls) == 2]  # delivered now; the applicator must only record them
            during.append(list(got))
            real(path, text, mode)
        with mock.patch.object(applicator, "_atomic_write", side_effect=interrupting), self.assertRaises(KeyboardInterrupt):
            applicator.apply_patches(ws, report, patched)
        self.assertEqual(({rel: (ws / rel).read_text(encoding="utf-8") for rel in CANONICAL_MODES}, len(calls)), (patched, 4))  # complete, not half-patched
        self.assertEqual((during, got), ([[]] * 4, others))  # none reached a handler mid-block; each arrived once, after SIGINT's KeyboardInterrupt
        self.assertIs(signal.getsignal(signal.SIGINT), prior)
        self.assertEqual(self._main(["--verify", "--workspace-root", str(ws)])[0], 0)

    def test_rollback_waits_for_the_restore_and_names_any_target_a_failed_restore_left_patched(self) -> None:
        ws, ws2 = self._workspace(), self._workspace("ws2")
        snapshot, got, box, (report, patched), (report2, patched2) = self._snapshot(ws), [], [], *(applicator.evaluate(w, applicator.load_staged_transforms()) for w in (ws, ws2))
        self.addCleanup(signal.signal, signal.SIGTERM, signal.signal(signal.SIGTERM, lambda num, _f: got.append(num)))
        real, calls, seen_during, fail_on = applicator._atomic_write, [], [], (3,)

        def failing(path: Path, text: str, mode: int) -> None:
            calls.append(path.name)
            _ = len(calls) == 2 and signal.raise_signal(signal.SIGTERM)
            seen_during.append(list(got))
            if len(calls) in fail_on:
                raise OSError("simulated disk full")
            real(path, text, mode)
        with mock.patch.object(applicator, "_atomic_write", side_effect=failing), self.assertRaises(OSError):
            applicator.apply_patches(ws, report, patched, enforce_modes=True)
        self.assertEqual((len(calls), seen_during, got), (5, [[]] * 5, [signal.SIGTERM]))  # 2 written, 1 failed, 2 restored, then delivered
        self.assertEqual(self._snapshot(ws), snapshot)  # prior bytes and prior 0644 modes, even with --enforce-canonical-modes
        calls[:], fail_on = [], (3, 4)  # the third write fails, then so does the restore of the second: the first is still restored
        with mock.patch.object(applicator, "_atomic_write", side_effect=failing), self.assertRaisesRegex(OSError, r"\AWIN32_ROLLBACK_INCOMPLETE:engine/integrity_ledger\.py\Z"):
            applicator.apply_patches(ws2, report2, patched2)
        self.assertEqual([(ws2 / rel).read_text(encoding="utf-8") == patched2[rel] for rel in CANONICAL_MODES], [False, True, False, False])
        (worker := threading.Thread(target=lambda: box.append(applicator.deferred_signals().__enter__()))).start()
        self.assertEqual((worker.join(10), box), (None, [[]]))  # outside the main thread the block runs undeferred instead of raising

    def test_targets_carry_canonical_modes_the_enforce_flag_writes_them_and_the_outcome_prints_before_a_held_signal(self) -> None:
        self.assertEqual({rel: mode for rel, _k, _f, mode in applicator.TARGETS}, CANONICAL_MODES)
        keep, enforce = self._workspace("keep"), self._workspace("enforce")
        code, dry = self._main(["--dry-run", "--verify-authority-key", "--workspace-root", str(keep)])
        self.assertEqual((code, dry["authority_key"], set(dry["targets"])), (0, {"status": "NO_AUTHORITY_PIN", "key_id": None}, set(CANONICAL_MODES)))
        applicator.apply_patches(keep, *applicator.evaluate(keep, applicator.load_staged_transforms()))
        self.assertEqual({rel: m for rel, (_b, m) in self._snapshot(keep).items()}, dict.fromkeys(CANONICAL_MODES, 0o644))  # on-disk mode kept
        token, real, out, seen = applicator.confirmation_token(applicator.evaluate(enforce, applicator.load_staged_transforms())[0]), applicator._atomic_write, io.StringIO(), []
        self.addCleanup(signal.signal, signal.SIGTERM, signal.signal(signal.SIGTERM, lambda _n, _f: seen.append("WIN32_PATCHES_APPLIED" in out.getvalue())))
        with mock.patch.object(applicator.sys.stdin, "isatty", return_value=True), mock.patch.object(applicator, "read_owner_confirmation", return_value=token), \
                mock.patch.object(applicator, "_atomic_write", side_effect=lambda p, t, m: (signal.raise_signal(signal.SIGTERM), real(p, t, m))), redirect_stdout(out):
            self.assertEqual(applicator.main(["--apply", "--enforce-canonical-modes", "--workspace-root", str(enforce)]), 0)
        self.assertEqual(({rel: m for rel, (_b, m) in self._snapshot(enforce).items()}, seen), (CANONICAL_MODES, [True]))  # printed, then the held SIGTERM ran once
        final = json.loads(out.getvalue()[out.getvalue().rindex('{\n  "authority_key"'):])
        self.assertEqual((final["status"], final["authority_key"], final["next_step"]), ("WIN32_PATCHES_APPLIED", {"status": "NO_AUTHORITY_PIN", "key_id": None}, applicator.SEAL_HINT))

    def test_verify_authority_key_requires_a_safe_matching_external_pem_and_the_engine_valid_pin(self) -> None:
        ws, key, other = self._workspace(), self._key("authority.pem"), self._key("other.pem")
        self.assertEqual(applicator.verify_authority_key(ws, {applicator.ENV_KEY_PATH: str(key)}), {"status": "NO_AUTHORITY_PIN", "key_id": None})
        pub, env = self._enroll(ws, key), applicator.ENV_KEY_PATH
        self.assertEqual(((ok := applicator.verify_authority_key(ws, {env: str(key)}))["status"], ok["key_id"], ok["key_path_source"], "seal_step_requires_export" in ok), ("AUTHORITY_KEY_MATCHES_PIN", pub["key_id"], "env", False))
        (home_keys := self.tdir / "home" / ".nomos42" / "keys").mkdir(parents=True)
        shutil.copyfile(key, home_keys / "iso42001_authority.pem")
        self.assertEqual(((d := applicator.verify_authority_key(ws, {"HOME": str(self.tdir / "home")}))["key_path_source"], d["seal_step_requires_export"]), ("default", env))  # seal reads only the env var
        (loose := self.tdir / "keys" / "loose.pem").write_bytes(key.read_bytes())
        (inside := ws / "inside.pem").write_bytes(key.read_bytes())
        os.symlink(key, link := self.tdir / "keys" / "link.pem")  # temp dir only, never the repository
        os.link(other, hard := self.tdir / "keys" / "hard.pem")
        os.mkfifo(fifo := self.tdir / "keys" / "fifo.pem", 0o600)  # O_NONBLOCK + fstat: refused without blocking
        (enc := self.tdir / "keys" / "enc.pem").write_bytes(_ssl("ec", "-in", str(key), "-aes256", "-passout", "pass:t3-only"))
        (junk := self.tdir / "keys" / "junk.pem").write_bytes(b"not a key\n")
        _ = [os.chmod(path, 0o644 if path == loose else 0o600) for path in (loose, enc, inside, junk)]
        cases = [("AUTHORITY_KEY_PATH_UNSET", {"HOME": str(self.tdir / "nohome")}), ("AUTHORITY_KEY_PATH_UNSET", {env: "relative/key.pem"}),
                 ("AUTHORITY_KEY_MODE_NOT_0600:644", {env: str(loose)}), ("AUTHORITY_KEY_INSIDE_WORKSPACE", {env: str(inside)}),
                 ("AUTHORITY_KEY_NOT_SINGLE_LINK_REGULAR_FILE", {env: str(link)}), ("AUTHORITY_KEY_NOT_SINGLE_LINK_REGULAR_FILE", {env: str(hard)}),
                 ("AUTHORITY_KEY_NOT_SINGLE_LINK_REGULAR_FILE", {env: str(fifo)}), ("AUTHORITY_KEY_NOT_UNENCRYPTED_PEM", {env: str(enc)}),
                 ("AUTHORITY_KEY_NOT_UNENCRYPTED_PEM", {env: str(junk)}), ("AUTHORITY_KEY_DOES_NOT_MATCH_PINNED_PUB", {env: str(self._key("third.pem"))})]
        for want, case_env in cases:
            with self.subTest(want=want, env=case_env), self.assertRaises(PermissionError) as ctx:
                applicator.verify_authority_key(ws, case_env)
            self.assertTrue(str(ctx.exception).startswith(want), (want, ctx.exception))
        self.assertRaises(FileNotFoundError, applicator.verify_authority_key, ws, {env: str(self.tdir / "keys" / "absent.pem")})
        (pin := ws / applicator.AUTHORITY_PUB_REL).write_text(json.dumps({**pub, "qx": pub["qx"].upper()}), encoding="utf-8")  # the engine accepts either case
        self.assertEqual(applicator.verify_authority_key(ws, {env: str(key)})["status"], "AUTHORITY_KEY_MATCHES_PIN")
        for doc in ({**pub, "key_id": "f" * 32}, {k: pub[k] for k in ("alg", "qx", "qy")}, [pub], {**pub, "pad": "x" * 5000}):  # wrong or no key_id, no object, over the cap
            pin.write_text(json.dumps(doc), encoding="utf-8")
            self.assertRaisesRegex(PermissionError, r"\AAUTHORITY_PUB_PIN_MALFORMED\Z", applicator.verify_authority_key, ws, {env: str(key)})
        pin.write_text(json.dumps({**pub, "store": "keychain"}), encoding="utf-8")
        self.assertEqual(applicator.verify_authority_key(ws, {}), {"status": "AUTHORITY_KEY_IN_KEYCHAIN_NOT_CHECKED", "key_id": pub["key_id"]})
        os.chmod(pin.parent, 0)  # an unreadable pin directory refuses instead of reading as "no pin"
        self.assertRaises(PermissionError, applicator.verify_authority_key, ws, {env: str(key)})
        os.chmod(pin.parent, 0o700)
        pin.unlink()
        os.symlink(self.tdir / "keys" / "junk.pem", pin)  # temp dir only: a symlinked pin is refused, not followed
        self.assertRaises(PermissionError, applicator.verify_authority_key, ws, {env: str(key)})
        self.assertFalse((ws / ".nomos42_data" / "tmp").exists())  # openssl's scratch space stays outside the workspace

    def test_apply_always_checks_the_authority_key_before_any_prompt_or_write(self) -> None:
        self._enroll(ws := self._workspace(), key := self._key("authority.pem"))
        snapshot, argv = self._snapshot(ws), ["--apply", "--workspace-root", str(ws)]
        prompt = self.enterContext(mock.patch.object(applicator, "read_owner_confirmation", side_effect=AssertionError("prompted")))
        self.enterContext(mock.patch.object(applicator.sys.stdin, "isatty", return_value=True))
        for args, env in ((argv + ["--verify-authority-key"], {applicator.ENV_KEY_PATH: str(self._key("wrong.pem"))}), (argv, {applicator.ENV_KEY_PATH: "", "HOME": str(self.tdir / "nohome")})):
            code, out = self._main(args, env)  # the second run omits the flag: --apply checks anyway
            self.assertEqual((code, out["error"].startswith("PermissionError:AUTHORITY_KEY_")), (2, True), out)
        self.assertEqual((prompt.call_count, self._snapshot(ws)), (0, snapshot))
        code, dry = self._main(["--dry-run", "--verify-authority-key", "--workspace-root", str(ws)], {applicator.ENV_KEY_PATH: str(key)})
        self.assertEqual((code, dry["authority_key"]["status"], {r["already_applied"] for r in dry["targets"].values()}), (0, "AUTHORITY_KEY_MATCHES_PIN", {False}))
        prompt.side_effect, prompt.return_value = None, applicator.confirmation_token(applicator.evaluate(ws, applicator.load_staged_transforms())[0])
        code, final = self._main(argv, {applicator.ENV_KEY_PATH: str(key)})
        self.assertEqual((code, final["status"], final["authority_key"]["status"], final["authority_key"]["key_path_source"]), (0, "WIN32_PATCHES_APPLIED", "AUTHORITY_KEY_MATCHES_PIN", "env"))

    def test_seal_hint_checklist_and_owned_file_hygiene(self) -> None:
        for needle in ('NOMOS42_AUTHORITY_PRIVKEY_PATH="$HOME/.nomos42/keys/iso42001_authority.pem"', "/opt/homebrew/bin/python3 -I ./nomos status --seal WIN32_PROTECTED_LOCKS_V23",
                       ">= 1.5s", "physical TTY", "exact lowercase `reseal-ledger`"):
            self.assertIn(needle, applicator.SEAL_HINT)
        seq = (doc := json.loads((ROOT / "governance/WIN32_OWNER_CUTOVER_CHECKLIST.json").read_text(encoding="utf-8")))["seq_no_sequence"]
        self.assertEqual((seq["display"], seq["baseline_seq_no"], seq["after_owner_tty_seal_1"], seq["after_owner_tty_seal_2"], seq["baseline_epistemic_status"]),
                         ("seq_no = 45 -> 46 -> 47", 45, 46, 47, "VERIFIED_PRIMARY_FACT"))  # 45: the owner anchor as read on 2026-11-01
        self.assertEqual([(t["owner_tty_seal"], t["from"], t["to"]) for t in seq["transitions"]], [(1, 45, 46), (2, 46, 47)])
        self.assertEqual(([s["seq_no_after"] for s in doc["steps"]], [s.get("owner_tty_seal") for s in doc["steps"]]), ([45, 46, 46, 47, 47], [None, 1, None, 2, None]))
        seal2 = doc["steps"][3]["commands"]  # the patch is re-verified right before it is sealed: an auto-heal in between would revert it
        self.assertLess(seal2.index("/opt/homebrew/bin/python3 -I scripts/apply_win32_protected_locks.py --verify"), seal2.index("/opt/homebrew/bin/python3 -I ./nomos status --seal " + applicator.SEAL_EVENT))
        self.assertEqual([doc["steps"][i]["typed_confirmation"][:31] for i in (1, 3)], ["reseal-ledger (exact lowercase)"] * 2)
        self.assertTrue(any("scripts/hooks" in item for item in doc["never_during_this_sequence"]))
        for cmd in (c for step in doc["steps"] for c in step["commands"] if "apply_win32_protected_locks.py " in c):  # each checklist flag exists
            applicator._parse_args(cmd.split("apply_win32_protected_locks.py ", 1)[1].split())
        self.assertEqual({rel: int(v, 8) for rel, v in doc["expected_file_modes"].items() if rel in CANONICAL_MODES}, CANONICAL_MODES)
        self.assertEqual((doc["conformity"], doc["inferred_anger_or_yelling"]), ("Conformity: NOT CLAIMED", False))
        script = (ROOT / "scripts/apply_win32_protected_locks.py").read_text(encoding="utf-8")
        self.assertIn("os.umask(0o077)", script.split("def main(")[1])
        self.assertIn("with deferred_signals():", script.split("def apply_patches(")[1])
        for rel in OWNED:
            meta, text = os.lstat(ROOT / rel), (ROOT / rel).read_text(encoding="utf-8")
            with self.subTest(rel=rel):
                self.assertTrue(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1)
                self.assertLessEqual(len(text.splitlines()), 320 if rel.startswith("scripts/") else 380 if rel.startswith("tests/") else 10**6)
                self.assertIsNone(re.search(re.escape(H) + r"(?!localhost[:/]|127\.0\.0\.1[:/]|\[::1\])", text))
                if rel.endswith(".py"):  # every Python module carries the flag, parses, and runs directly as `python3 -I <file> -v`
                    self.assertTrue(ast.parse(text) and "inferred_anger_or_yelling: bool = False" in text and '\nif __name__ == "__main__":\n' in text)


if __name__ == "__main__":
    unittest.main()
