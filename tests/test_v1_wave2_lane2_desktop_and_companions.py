"""V1 Wave 2 Lane 2: writable workspace split, pre-download update manifests, V7-V9 optical `diff_sha256` pinning, companions.
Conformity: NOT CLAIMED. These tests measure code paths on this machine; no device, store or field result is claimed."""

from __future__ import annotations

import base64, hashlib, json, os, re, shutil, stat, subprocess, sys, tempfile, unittest  # noqa: E401
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT, ROOT / "tests"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from apps.command_center.server import CommandCenterStudio  # noqa: E402
from apps.desktop_shell import updater_verifier as uv  # noqa: E402
from apps.verification.companion_receipt_verifier import canonical_companion_transcript  # noqa: E402
from apps.verification.optical_receipt_handoff import (  # noqa: E402
    decode_optical_pairing_payload,
    encode_optical_companion_token,
    encode_optical_pairing_challenge_qr,
)
from apps.verification.qr_iso18004 import QR_MAX_PAYLOAD_BYTES, _bch_version_bits, encode_iso18004_qr_matrix  # noqa: E402
from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
from guardian_enrollment_support import enroll_with_tty_approval  # noqa: E402

inferred_anger_or_yelling: bool = False

VA = "apps/verification"
SRC_TAURI = ROOT / "apps/desktop_shell/src-tauri"
CARGO_HOME = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo")
CARGO = CARGO_HOME / "bin" / ("cargo.exe" if sys.platform == "win32" else "cargo")
CARGO_ENV_KEYS = ("PATH", "HOME", "TMPDIR", "LANG", "RUSTUP_HOME", "CARGO_HOME", "RUSTUP_TOOLCHAIN")
def warm_cargo_target(raw: str) -> str | None:
    """[W6-F06] Reuse an existing non-symlink CARGO_TARGET_DIR strictly outside ROOT; None selects a cold temporary target."""
    p = Path(raw) if raw and os.path.isabs(raw) and "\x00" not in raw else None
    st = os.lstat(p) if p is not None and p.is_dir() and not p.is_symlink() else None  # own, not group/world-writable
    ok = st is not None and (sys.platform == "win32" or (st.st_uid == os.getuid() and not st.st_mode & 0o022)) and p.resolve() != ROOT and ROOT not in p.resolve().parents
    return str(p.resolve()) if ok and p is not None else None
OPENSSL = shutil.which("openssl") or "/usr/bin/openssl"
SWIFTC = "/usr/bin/swiftc"
DIFF, OTHER = "cd" * 32, "ef" * 32
LOC_CAPS = {
    "apps/desktop_shell/src-tauri/src/workspace_paths.rs": 150, "apps/desktop_shell/src-tauri/src/shell_process.rs": 340,
    "apps/desktop_shell/updater_verifier.py": 275,
    f"{VA}/qr_iso18004.py": 245, f"{VA}/optical_receipt_handoff.py": 250, f"{VA}/companion_receipt_verifier.py": 155,
    f"{VA}/portal_verify_routes.py": 238, f"{VA}/portal_handoff_routes.py": 199, "apps/command_center/server.py": 335,
    "tests/test_v1_wave2_lane2_desktop_and_companions.py": 380,
}
NATIVE_FILES = (
    f"{VA}/macos_desktop/NomosVerifierApp.swift", f"{VA}/ios_companion/NomosMobileApp.swift", f"{VA}/ios_companion/project.yml",
    f"{VA}/watchos/NomosWatchApp.swift", f"{VA}/wearos/NomosWatchApprovalActivity.kt", f"{VA}/wearos/bootstrap_gradle_wrapper.sh",
    "apps/command_center/static/os_layer.js",
)
OWNED_FILES = (*LOC_CAPS, *NATIVE_FILES)


def _text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


class TestScopeHygiene(unittest.TestCase):
    def test_owned_files_are_regular_single_link_and_within_loc_caps(self) -> None:
        for rel in OWNED_FILES:
            meta = os.lstat(ROOT / rel)
            self.assertTrue(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1, rel)
        for rel, cap in {**LOC_CAPS, "apps/desktop_shell/src-tauri/src/main.rs": 320}.items():
            self.assertLessEqual(len(_text(rel).splitlines()), cap, rel)
        self.assertFalse((SRC_TAURI / "target").exists())

    def test_verification_files_hold_no_lan_or_plaintext_hosts(self) -> None:
        for rel in (r for r in OWNED_FILES if not r.startswith("tests/")):  # this file holds the needles
            text = _text(rel)
            self.assertNotIn("0.0.0.0", text, rel)
            self.assertIsNone(re.search(r"[A-Za-z0-9-]\.local\b(?!host)", text), rel)
            if rel.startswith(VA):
                self.assertEqual(re.findall("http" + r"://(?!localhost|127\.0\.0\.1|\[::1\])[^\s\"'`]+", text), [], rel)

    def test_rust_shell_forwards_only_a_validated_workspace_root(self) -> None:
        proc = _text("apps/desktop_shell/src-tauri/src/shell_process.rs")
        self.assertIn('#[path = "workspace_paths.rs"] pub(crate) mod workspace_paths;', proc)
        for key in ('"COMPLIAHEAD_ROOT"', '"LOCALAPPDATA"', '"XDG_DATA_HOME"'):
            self.assertIn(key, proc)
        for needle in ("workspace_paths::validated_env_override()", '.env("COMPLIAHEAD_ROOT", &ws_root)', ".current_dir(&ws_root)"):
            self.assertIn(needle, proc)

    def test_gradle_bootstrap_is_executable_pins_8_7_and_refuses_without_gradle(self) -> None:
        rel = f"{VA}/wearos/bootstrap_gradle_wrapper.sh"
        script = _text(rel)
        if sys.platform != "win32": self.assertEqual(stat.S_IMODE(os.lstat(ROOT / rel).st_mode), 0o755)
        for needle in ("set -euo pipefail", 'GRADLE_VERSION="8.7"', "MIN_MINOR=5", "WRAPPER_JAR_SHA256_MISMATCH",
                       "544c35d6bd849ae8a5ed0bcea39ba677dc40f49df7d1835561582da2009b961d",
                       "cb0da6751c2b753a16ac168bb354870ebb1e162e9083f116729cec9c781156b8"):
            self.assertIn(needle, script)
        if sys.platform != "win32": self.assertEqual(subprocess.run(["/bin/bash", "-n", str(ROOT / rel)], check=False).returncode, 0)
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as bin_dir:
            (copy := Path(tmp) / "bootstrap_gradle_wrapper.sh").write_text(script, encoding="utf-8")
            if (dn := shutil.which("dirname")): os.symlink(dn, Path(bin_dir) / "dirname")
            if sys.platform != "win32": proc = subprocess.run(["/bin/bash", str(copy)], env={"PATH": bin_dir}, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False); self.assertEqual((proc.returncode, proc.stderr.split(":")[0]), (2, "BOOTSTRAP_REFUSED"))
            self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()), ["bootstrap_gradle_wrapper.sh"])


@unittest.skipUnless(CARGO.is_file() and (CARGO_HOME / "registry" / "cache").is_dir(), "cargo or offline registry cache unavailable")
class TestRustWorkspaceSplit(unittest.TestCase):
    def test_cargo_unit_tests_pass_with_a_temporary_target_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = {k: v for k, v in os.environ.items() if k in CARGO_ENV_KEYS or k.upper() in {"SYSTEMROOT", "USERPROFILE", "LOCALAPPDATA", "TEMP", "TMP", "LIB", "INCLUDE", "PATHEXT", "COMSPEC", "PROGRAMFILES", "PROGRAMFILES(X86)"}}
            env["CARGO_TARGET_DIR"] = warm_cargo_target(os.environ.get("CARGO_TARGET_DIR", "")) or str(Path(tmp) / "target")
            cmd = [str(CARGO), "test", "--offline", "--locked", "--manifest-path", str(SRC_TAURI / "Cargo.toml"), "--", "--nocapture", "--test-threads=1"]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=1800, env=env, check=False)
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, out[-3000:])
        self.assertRegex(out, r"test result: ok\. \d+ passed; 0 failed")
        names = ("windows_private_workspace_round_trip", "windows_workspace_rejects_overrides_and_relative_paths") if sys.platform == "win32" else (
            "applications_root_admin_accepted_on_macos_and_writable_dirs_refused", "bundled_runtime_redirects_to_private_workspace_and_override_wins")
        for name in (*names, "bundle_layouts_and_default_workspace_dirs"):
            self.assertRegex(out, rf"::{re.escape(name)} \.\.\. (?:WORKSPACE_REDIRECT_EXERCISED\r?\n)?ok\b")
        if sys.platform != "win32":
            self.assertIn("WORKSPACE_REDIRECT_EXERCISED", out)
        self.assertFalse((SRC_TAURI / "target").exists())


class TestUpdateManifestBeforeDownload(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from bootstrap.authority_signer import generate_private_pem, public_point_from_pem, sign_with_pem

        cls._tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._tmp.cleanup)
        ws = Path(cls._tmp.name)
        pem = generate_private_pem(ws)
        qx, qy = public_point_from_pem(ws, pem)
        cls.pub = {"alg": "ES256", "qx": qx, "qy": qy}
        cls.signer = staticmethod(lambda m: sign_with_pem(ws, pem, m))
        cls.url, cls.blob = "https://releases.compliahead.org/23.1.0/CompliAhead.app.tar.gz", b"compliahead 23.1.0 bytes"

    def _manifest(self, expires_at: str | None = "2026-12-01T00:00:00Z") -> str:
        return uv.build_latest_json("23.1.0", "2026-10-31T00:00:00Z", "notes", {"darwin-aarch64": (self.url, self.blob)}, self.signer, expires_at=expires_at)

    def _refused(self, manifest: str, now_iso: str | None = "2026-11-01T00:00:00Z") -> str:
        with self.assertRaises(uv.UpdaterVerificationError) as ctx:
            uv.verify_update_manifest(manifest, "darwin-aarch64", "23.0.0", self.pub, now_iso=now_iso)
        return str(ctx.exception)

    def test_manifest_verifies_before_any_artifact_and_feeds_the_digest_check(self) -> None:
        manifest = self._manifest()
        res = uv.verify_update_manifest(manifest, "darwin-aarch64", "23.0.0", self.pub, now_iso="2026-11-01T00:00:00Z")
        want = {"status": "MANIFEST_VERIFIED", "platform": "darwin-aarch64", "to_version": "23.1.0", "url": self.url,
                "expected_sha256": hashlib.sha256(self.blob).hexdigest()}
        self.assertEqual(res, want)
        self.assertEqual(uv.verify_update(manifest, "darwin-aarch64", self.blob, "23.0.0", self.pub, now_iso="2026-11-01T00:00:00Z")["status"], "UPDATE_VERIFIED")
        self.assertNotIn("expires_at", json.loads(self._manifest(None)))
        self.assertEqual(uv.verify_update_manifest(self._manifest(None), "darwin-aarch64", "23.0.0", self.pub, now_iso=None)["status"], "MANIFEST_VERIFIED")
        moved = json.loads(manifest)
        moved["platforms"]["darwin-aarch64"]["url"] = self.url.replace("23.1.0/", "23.1.0/x/")
        self.assertIn("UPDATER_SIGNATURE_INVALID", self._refused(json.dumps(moved)))

    def test_expired_stripped_or_extended_expiry_is_refused(self) -> None:
        manifest = self._manifest()
        self.assertIn("UPDATER_MANIFEST_EXPIRED", self._refused(manifest, now_iso="2026-12-01T00:00:00Z"))
        self.assertIn("UPDATER_MANIFEST_EXPIRED", self._refused(self._manifest("2001-01-01T00:00:00Z"), now_iso=None))
        for change in (lambda d: d.pop("expires_at"), lambda d: d.update(expires_at="2099-01-01T00:00:00Z")):
            doc = json.loads(manifest)
            change(doc)
            self.assertIn("UPDATER_SIGNATURE_INVALID", self._refused(json.dumps(doc)))
        self.assertIn("UPDATER_MANIFEST_EXPIRY_INVALID", self._refused(manifest.replace("2026-12-01T00:00:00Z", "tomorrow")))

    def test_internal_and_non_canonical_hosts_are_ssrf_blocked(self) -> None:
        blocked = ("https://localhost/a", "https://127.0.0.1/a", "https://10.0.0.8/a", "https://169.254.169.254/a",
                   "https://100.64.0.1/a", "https://[::1]/a", "https://[::ffff:127.0.0.1]/a", "https://[2002:7f00:1::]/a",
                   "https://[64:ff9b::a00:1]/a", "https://127.1/a", "https://0x7f.1/a", "https://2130706433/a",
                   "https://studio.internal/a", "https://Printer.LOCAL./a", "https://releases.compliahead.org:8443/a", "https://router/a",
                   "https://nas.home.arpa/a", "https://x.corp/a", "https://foo.lan/a", "https://[v1.x]/a", "https://ex.com../a",
                   "https://[2001:4860:4860::8888%25eth0]/a")
        for url in blocked:
            with self.assertRaises(uv.UpdaterVerificationError, msg=url) as ctx:
                uv.require_https_url(url)
            self.assertIn("UPDATER_URL_SSRF_BLOCKED", str(ctx.exception), url)
        self.assertRaisesRegex(uv.UpdaterVerificationError, "UPDATER_URL_INVALID", uv.require_https_url, "https://a\uff20b.com/")
        for url in (self.url, "https://8.8.8.8/a", "https://releases.compliahead.org:443/a", "https://releases.compliahead.org./a"):
            self.assertEqual(uv.require_https_url(url), url)


class TestQrV7ToV9AndOpticalDiff(unittest.TestCase):
    CH = {"challenge_b64url": "Q" * 43, "confirm_candidates": [12, 34, 56], "semantic_target": "PUBLISH_RELEASE", "ticket_id": ""}

    def test_versions_7_to_9_cover_up_to_230_bytes_with_iso_version_info(self) -> None:
        for size, modules in ((134, 41), (135, 45), (154, 45), (155, 49), (192, 49), (193, 53), (230, 53)):
            self.assertEqual(len(encode_iso18004_qr_matrix("x" * size)), modules, size)
        self.assertEqual(QR_MAX_PAYLOAD_BYTES, 230)
        self.assertRaises(ValueError, encode_iso18004_qr_matrix, "x" * 231)
        self.assertEqual([_bch_version_bits(v) for v in (7, 8, 9)], [0x07C94, 0x085BC, 0x09A99])  # ISO/IEC 18004 Annex D

    def test_pairing_d_round_trips_and_caps_follow_the_binding(self) -> None:
        plain = encode_optical_pairing_challenge_qr(self.CH, "k" * 22)
        self.assertLessEqual(plain["optical_payload_bytes"], 134)
        self.assertIn(plain["optical_qr_modules"], range(21, 42, 4))
        self.assertNotIn("diff_sha256", decode_optical_pairing_payload(plain["optical_payload"]))
        with self.assertRaisesRegex(ValueError, "EXCEEDS_QR_V9L"):  # the portal then drops `k` (`_optical_view`)
            encode_optical_pairing_challenge_qr({**self.CH, "diff_sha256": DIFF, "ticket_id": "T" * 64}, "k" * 22)
        self.assertEqual(encode_optical_pairing_challenge_qr({**self.CH, "diff_sha256": DIFF, "ticket_id": "T" * 64})["optical_qr_modules"], 53)
        pinned = encode_optical_pairing_challenge_qr({**self.CH, "diff_sha256": DIFF, "ticket_id": "T" * 24}, "k" * 22)
        self.assertEqual((pinned["optical_diff_sha256_bound"], pinned["optical_qr_modules"] in (45, 49, 53)), (True, True))
        self.assertLessEqual(pinned["optical_payload_bytes"], 230)
        self.assertEqual(decode_optical_pairing_payload(pinned["optical_payload"])["diff_sha256"], DIFF)
        self.assertRaisesRegex(ValueError, "OPTICAL_CHALLENGE_DIFF_INVALID", encode_optical_pairing_challenge_qr, {**self.CH, "diff_sha256": "CD" * 32})
        obj = json.loads(pinned["optical_payload"][5:])
        for bad in (obj["d"][:42], obj["d"][:42] + "B"):  # truncated, then non-canonical trailing bits
            with self.assertRaisesRegex(ValueError, "OPTICAL_PAIRING_DIFF_INVALID"):
                decode_optical_pairing_payload("CA1P." + json.dumps({**obj, "d": bad}, separators=(",", ":")))
        long_plain = "CA1P." + json.dumps({"c": "Q" * 43, "n": [12, 34, 56], "s": "S" * 64, "t": "T" * 64})
        self.assertRaisesRegex(ValueError, "OPTICAL_PAIRING_PAYLOAD_TOO_LONG", decode_optical_pairing_payload, long_plain)


@unittest.skipIf(sys.platform == "win32" or not Path(OPENSSL).is_file(), "POSIX + openssl is required")
class TestStudioDiffPinning(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=os.path.realpath(tempfile.gettempdir()))
        self.addCleanup(self._tmp.cleanup)
        self.ws = Path(self._tmp.name)
        self.ledger = PersistentWormLedgerFIM(self.ws)
        self.studio = CommandCenterStudio(workspace_root=self.ws, rp_id="localhost", origin="http://localhost:8433")
        self.hdrs = {"Host": "localhost:8433", "Origin": "http://localhost:8433", "X-CompliAhead-CSRF": self.studio.csrf_token}
        self.key = self.ws / "guardian.pem"
        subprocess.run([OPENSSL, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(self.key)], check=True, capture_output=True)
        pub = subprocess.run([OPENSSL, "ec", "-in", str(self.key), "-pubout"], check=True, capture_output=True, text=True).stdout
        code, body = enroll_with_tty_approval(lambda p: self._call("POST", "/api/enroll-guardian", p), self.ws, {"credential_id": "wrist-1", "public_key_spki_pem": pub})
        self.assertEqual(code, 200, body)

    def _call(self, method: str, path: str, payload: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        body = json.dumps(payload).encode("utf-8") if payload is not None else b""
        code, _, raw = self.studio.dispatch_request(method, path, self.hdrs, body)
        return code, json.loads(raw)

    def _mint(self, query: str) -> dict[str, Any]:
        code, out = self._call("GET", query)
        self.assertEqual(code, 200, out)
        self.studio.portal.active_challenges[out["challenge"]["challenge_b64url"]]["issued_monotonic"] -= 3.0
        return out

    def _submit(self, ch: dict[str, Any], diff: str, route: str = "/api/companion-optical") -> tuple[int, dict[str, Any]]:
        ticket = str(ch.get("ticket_id") or "")
        transcript = canonical_companion_transcript(ch["challenge_b64url"], ticket, diff, ch["confirm_code"], 1850)
        der = subprocess.run([OPENSSL, "dgst", "-sha256", "-sign", str(self.key)], input=transcript, check=True, capture_output=True).stdout
        receipt = {"challenge_b64url": ch["challenge_b64url"], "credential_id": "wrist-1", "ticket_id": ticket, "diff_sha256": diff,
                   "selected_code": ch["confirm_code"], "dwell_ms": 1850, "signature_b64url": base64.urlsafe_b64encode(der).rstrip(b"=").decode("ascii")}
        return self._call("POST", route, {"optical_token": encode_optical_companion_token(receipt)})

    def test_optical_qr_route_pins_the_digest_in_challenge_peek_and_qr(self) -> None:
        out = self._mint(f"/api/challenge/optical-qr?diff_sha256={DIFF}&semantic_target=PUBLISH_RELEASE")
        ch = out["challenge"]
        self.assertEqual(ch["diff_sha256"], DIFF)
        self.assertIn(out["optical"]["optical_qr_modules"], (45, 49, 53))
        self.assertEqual(decode_optical_pairing_payload(out["optical"]["optical_payload"])["diff_sha256"], DIFF)
        code, peek = self._call("GET", f"/api/challenge?challenge_id={ch['challenge_b64url']}&optical=1")
        self.assertEqual((code, peek["challenge"]["diff_sha256"]), (200, DIFF))
        self.assertNotIn("confirm_code", peek["challenge"])
        self.assertEqual(decode_optical_pairing_payload(peek["optical"]["optical_payload"])["diff_sha256"], DIFF)
        code, refused = self._submit(ch, OTHER)
        self.assertEqual((code, refused["reason"]), (403, "DIFF_SHA256_MISMATCH"))
        ch = self._mint(f"/api/challenge?diff_sha256={DIFF}")["challenge"]
        code, ok = self._submit(ch, DIFF)
        self.assertEqual(code, 200, ok)
        self.assertIs(ok["receipt_verified"], True)
        self.assertEqual(self._call("GET", "/api/challenge/optical-qr?diff_sha256=xyz"), (400, {"error": "INVALID_DIFF_SHA256"}))

    def test_generic_challenge_and_studio_ceremony_diff_pinning(self) -> None:
        js = _text("apps/command_center/static/os_layer.js")
        fn = js[js.index("async function mintLiveReleaseChallenge"):js.index("async function mintLiveReleaseChallenge") + 700]
        self.assertTrue("ui.ceremonyAnchorPromise" in fn and "'&diff_sha256='" in fn and "'/api/challenge?semantic_target=PUBLISH_RELEASE' + diffQs" in fn)
        ch = self._mint("/api/challenge?semantic_target=PUBLISH_RELEASE")["challenge"]
        self.assertFalse(ch.get("diff_sha256"))
        code, ok = self._submit(ch, OTHER, route="/api/companion-receipt")
        self.assertEqual(code, 200, ok)

    def test_ticket_bound_challenge_takes_the_ledger_digest(self) -> None:
        ticket = self.ledger.spool_stepup_ticket("Publish release", DIFF, "PUBLISH_RELEASE")
        ch = self._mint(f"/api/challenge/optical-qr?ticket_id={ticket}")["challenge"]
        self.assertEqual((ch["ticket_id"], ch["diff_sha256"]), (ticket, DIFF))
        live = len(self.studio.portal.active_challenges)  # refused mints below are withdrawn, not left live
        self.assertEqual(self._call("GET", f"/api/challenge?ticket_id={ticket}&diff_sha256={OTHER}"), (409, {"error": "DIFF_SHA256_TICKET_MISMATCH"}))
        self.assertEqual(self._call("GET", "/api/challenge/optical-qr?ticket_id=tkt-unknown"), (409, {"error": "TICKET_NOT_PENDING"}))
        self.assertEqual(len(self.studio.portal.active_challenges), live)
        plain = self._mint(f"/api/challenge?ticket_id={ticket}")["challenge"]  # unpinned at mint, bound at receipt time
        self.assertFalse(plain.get("diff_sha256"))
        self.assertEqual((lambda r: (r[0], r[1]["reason"]))(self._submit(plain, OTHER)), (403, "DIFF_SHA256_MISMATCH"))
        code, ok = self._submit(self._mint(f"/api/challenge?ticket_id={ticket}")["challenge"], DIFF)
        self.assertEqual(code, 200, ok)
        self.assertIs(ok["worm_ticket_approved"], False)


class TestNativeCompanions(unittest.TestCase):
    MOBILE, WATCH, DESK = f"{VA}/ios_companion/NomosMobileApp.swift", f"{VA}/watchos/NomosWatchApp.swift", f"{VA}/macos_desktop/NomosVerifierApp.swift"
    KT = f"{VA}/wearos/NomosWatchApprovalActivity.kt"

    def test_companions_sign_only_a_pinned_or_typed_digest(self) -> None:
        mobile, watch, kotlin = _text(self.MOBILE), _text(self.WATCH), _text(self.KT)
        block = re.compile(r"private func canonicalCompanionTranscript\(.*?\n}\n", re.S)
        self.assertEqual(len({block.search(_text(rel)).group(0) for rel in (self.MOBILE, self.WATCH, self.DESK)}), 1)  # type: ignore[union-attr]
        self.assertNotIn("semanticTarget.utf8", mobile)
        for text in (mobile, watch):
            self.assertIn('obj["d"]', text)
            self.assertIn("isHex64(", text)
        self.assertIn('challenge["diff_sha256"]', mobile)
        self.assertIn("CompanionQrGridView(payload: vm.opticalToken", watch)
        self.assertIn("exportedGuardianPublicKeyPem()", watch)
        self.assertIn('obj.has("d")', kotlin)
        self.assertIn("QrMatrixView(this, it)", kotlin)
        signing = kotlin[kotlin.index("private fun requestSignature("):kotlin.index("private fun signAndSubmit(")]
        self.assertNotIn("getStringExtra", signing)
        self.assertIn("HEX64_PATTERN.matches(digest)", signing)
        desk = _text(self.DESK)
        for needle in ("authenticationContext:", "errSecMissingEntitlement", "VIRTUAL_CAMERA_BLOCKED:NO_PHYSICAL_CAMERA_REMAINS"):
            self.assertIn(needle, desk)

    @unittest.skipUnless(Path(SWIFTC).is_file(), "swiftc is required")
    def test_swift_sources_parse(self) -> None:
        for rel in (self.MOBILE, self.WATCH, f"{VA}/ios_companion/Package.swift"):
            proc = subprocess.run([SWIFTC, "-parse", str(ROOT / rel)], capture_output=True, text=True, timeout=300, check=False)
            self.assertEqual(proc.returncode, 0, f"{rel}: {proc.stderr[-1500:]}")

    @unittest.skipUnless(shutil.which("xcrun"), "xcrun is required")
    def test_companions_typecheck_against_simulator_sdks(self) -> None:
        for sdk, target, rel in (("iphonesimulator", "arm64-apple-ios17.0-simulator", self.MOBILE),
                                 ("watchsimulator", "arm64-apple-watchos10.0-simulator", self.WATCH)):
            if subprocess.run(["xcrun", "--sdk", sdk, "--show-sdk-path"], capture_output=True, check=False).returncode != 0:
                self.skipTest(f"{sdk} SDK not installed")
            with tempfile.TemporaryDirectory() as cache:
                cmd = ["xcrun", "--sdk", sdk, "swiftc", "-disable-sandbox", "-parse-as-library", "-typecheck", "-target", target, "-module-cache-path", cache, str(ROOT / rel)]
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600, check=False, env={**os.environ, "CLANG_MODULE_CACHE_PATH": cache})
            self.assertEqual(proc.returncode, 0, f"{rel}: {proc.stderr[-1500:]}")

    @unittest.skipUnless(sys.platform == "darwin" and Path(SWIFTC).is_file(), "macOS swiftc is required")
    def test_macos_verifier_bundle_compiles(self) -> None:
        from scripts.build_macos_app_bundle import build_macos_verifier_app_bundle

        with tempfile.TemporaryDirectory() as tmp:
            res = build_macos_verifier_app_bundle(Path(tmp), compile_binary=True)
            self.assertTrue(res["binary_compiled"])
            self.assertEqual(len(res["executable_sha256"]), 64)
            self.assertTrue(res["zero_symlinks_verified"])

    @unittest.skipUnless(shutil.which("xcodegen"), "xcodegen is required")
    def test_project_spec_generates_single_target_watch_app(self) -> None:
        spec = _text(f"{VA}/ios_companion/project.yml")
        for needle in ("CompliAheadMobile:", "CompliAheadWatch:", 'iOS: "17.0"', 'watchOS: "10.0"', "INFOPLIST_FILE", "CODE_SIGN_ENTITLEMENTS",
                       'WATCHOS_DEPLOYMENT_TARGET: "10.0"', "SDKROOT: watchos", 'IPHONEOS_DEPLOYMENT_TARGET: "17.0"'):
            self.assertIn(needle, spec)
        before = sorted(p.name for p in (ROOT / VA / "ios_companion").iterdir())
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(["xcodegen", "generate", "--spec", str(ROOT / VA / "ios_companion/project.yml"), "--project", tmp, "--quiet"],
                                  capture_output=True, text=True, timeout=300, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr[-1500:])
            pbx = (Path(tmp) / "CompliAheadMobile.xcodeproj/project.pbxproj").read_text(encoding="utf-8")
        self.assertIn("WATCHOS_DEPLOYMENT_TARGET = 10.0;", pbx)
        self.assertEqual(sorted(p.name for p in (ROOT / VA / "ios_companion").iterdir()), before)

    @unittest.skipUnless(shutil.which("kotlinc") and shutil.which("java"), "kotlinc and java are required")
    def test_kotlin_qr_encoder_matches_the_python_encoder(self) -> None:
        obj = re.search(r"^object CompanionQr \{.*?^\}\n", _text(self.KT), re.S | re.M)
        self.assertIsNotNone(obj, "object CompanionQr moved or changed shape")
        sizes = (1, 40, 134, 135, 154, 155, 192, 193, 230)
        calls = "\n".join(f'    show("{"q" * n}")' for n in sizes)
        source = obj.group(0) + (  # type: ignore[union-attr]
            'fun show(text: String) { val m = CompanionQr.encode(text)!!; println(m.joinToString("/") { r -> r.joinToString("") { if (it) "1" else "0" } }) }\n'
            f'fun main() {{\n{calls}\n    println(CompanionQr.encode("q".repeat(859)) == null)\n}}\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            src, jar = Path(tmp) / "qr.kt", Path(tmp) / "qr.jar"
            src.write_text(source, encoding="utf-8")
            build = subprocess.run([shutil.which("kotlinc") or "kotlinc", str(src), "-include-runtime", "-d", str(jar)], capture_output=True, text=True, timeout=600, check=False, cwd=tmp)
            self.assertEqual(build.returncode, 0, build.stderr[-2000:])
            run = subprocess.run([shutil.which("java") or "java", "-jar", str(jar)], capture_output=True, text=True, timeout=120, check=False, cwd=tmp)
        self.assertEqual(run.returncode, 0, run.stderr[-2000:])
        want = ["/".join("".join(str(v) for v in row) for row in encode_iso18004_qr_matrix("q" * n)) for n in sizes]
        self.assertEqual(run.stdout.split(), [*want, "true"])


if __name__ == "__main__":
    unittest.main()
