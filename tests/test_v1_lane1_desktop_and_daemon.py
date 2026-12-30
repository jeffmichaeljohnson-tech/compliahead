"""V1 Lane 1: clean-venv service manifests, reentrant binder lock, Tauri icons/config, signed updater, entitlements, wiring."""

from __future__ import annotations

import ast, json, os, plistlib, re, shlex, shutil, struct, subprocess, sys, tempfile, threading, unittest, venv, zlib  # noqa: E401
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.autopilot import binder_organizer as bo, service_manifests as sm  # noqa: E402
from apps.desktop_shell import updater_verifier as uv  # noqa: E402
from patches import apply_protected_wiring as wiring  # noqa: E402
from scripts import build_macos_app_bundle as bundle  # noqa: E402

inferred_anger_or_yelling: bool = False
ICONS = ROOT / "apps" / "desktop_shell" / "src-tauri" / "icons"
WHEEL_PACKAGES = ("apps", "arena", "bootstrap", "cloud", "engine", "extensions", "governance", "platforms", "readiness", "scripts", "shields", "standards")


def _tmpdir(case: unittest.TestCase) -> Path:
    tmp = tempfile.TemporaryDirectory()
    case.addCleanup(tmp.cleanup)
    return Path(tmp.name).resolve()


class TestCleanVenvServiceManifests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = _tmpdir(self)
        self.venv_dir = self.tmp / "venv"
        venv.EnvBuilder(symlinks=True, with_pip=False).create(self.venv_dir)
        self.venv_py = self.venv_dir / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python3")
        self.ws = self.tmp / "ws"
        self.ws.mkdir()

    def test_desktop_launchers_and_git_hooks_keep_packaged_scripts_read_only(self) -> None:
        manifests = sm.render_os_service_manifests(self.ws)
        mac = plistlib.loads(manifests["macos_launchagent_plist"].encode())["ProgramArguments"]
        self.assertEqual(mac[1:4], ["-I", "-B", str(ROOT / "compliahead")])
        self.assertIn(" -I -B ", manifests["linux_systemd_unit"])
        self.assertIn("<Arguments>-I -B ", manifests["windows_task_xml"])
        for event in ("pre_commit", "pre_push"):
            line = manifests[f"git_{event}_hook"].splitlines()[-1]
            args = shlex.split(line)
            start = args.index("-I")
            self.assertEqual(args[start:start + 3], ["-I", "-B", str(ROOT / "bootstrap/publish_gate.py")])

    def test_module_mode_emits_unresolved_venv_interpreter(self) -> None:
        if sys.platform != "win32": self.assertTrue(self.venv_py.is_symlink(), "venv interpreter is expected to be a symlink")
        with mock.patch.object(sm.sys, "executable", str(self.venv_py)):
            out = sm.render_os_service_manifests(self.ws, force_module_mode=True)
        args = plistlib.loads(out["macos_launchagent_plist"].encode("utf-8"))["ProgramArguments"]
        self.assertEqual(args[:4], [str(self.venv_py), "-I", "-m", "bootstrap.cli_main"])
        self.assertNotEqual(args[0], str(self.venv_py.resolve()))
        self.assertIn(f"ExecStart={sm._systemd_quote_arg(str(self.venv_py), is_command=True)} -I -m bootstrap.cli_main", out["linux_systemd_unit"])
        self.assertIn(f"<Command>{self.venv_py}</Command>", out["windows_task_xml"])
        (odd := self.tmp / "ws%h$HOME").mkdir()
        unit = sm.render_os_service_manifests(odd, force_module_mode=True)["linux_systemd_unit"]
        self.assertIn("ws%%h$$HOME", unit.split("ExecStart=")[1])
        self.assertIn("WorkingDirectory=" + str(odd).replace("%", "%%"), unit)

    @unittest.skipUnless(Path(sm.HOMEBREW_PYTHON).is_file(), "Homebrew python3 not installed")
    def test_script_mode_keeps_pinned_homebrew_interpreter(self) -> None:
        with mock.patch.object(sm.sys, "executable", str(self.venv_py)):
            self.assertEqual(sm.select_service_python(True), sm.HOMEBREW_PYTHON)

    def test_unusable_sys_executable_falls_back(self) -> None:
        for bad in ("", "relative/python3", str(self.tmp / "missing"), str(self.tmp), "/bin/py\nthon", None):
            with self.subTest(bad=bad), mock.patch.object(sm.sys, "executable", bad):
                with mock.patch.object(sm, "HOMEBREW_PYTHON", str(self.venv_py)):  # any usable interpreter stands in
                    self.assertEqual(sm.select_service_python(False), str(self.venv_py))
                with mock.patch.object(sm, "HOMEBREW_PYTHON", str(self.tmp / "absent")), self.assertRaises(ValueError):
                    sm.select_service_python(False)

    def test_wheel_layout_venv_runs_module_entrypoint_only_unresolved(self) -> None:
        site = (self.venv_dir / "Lib/site-packages") if sys.platform == "win32" else next((self.venv_dir / "lib").glob("python3.*")) / "site-packages"
        skip = shutil.ignore_patterns("__pycache__", "*.pyc", ".nomos42_data", "src-tauri", "target")
        for pkg in WHEEL_PACKAGES:
            shutil.copytree(ROOT / pkg, site / pkg, symlinks=False, ignore=skip)
        code = "import json, sys; from pathlib import Path; from apps.autopilot.service_manifests import render_os_service_manifests as r; print(json.dumps(r(Path(sys.argv[1]))['macos_launchagent_plist']))"
        proc = subprocess.run([str(self.venv_py), "-I", "-c", code, str(self.ws)], capture_output=True, text=True, timeout=120, check=False, cwd=str(self.tmp))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        args = plistlib.loads(json.loads(proc.stdout).encode("utf-8"))["ProgramArguments"]
        self.assertEqual(args[:4], [str(self.venv_py), "-I", "-m", "bootstrap.cli_main"])
        ok = subprocess.run([args[0], "-I", "-m", "bootstrap.cli_main", "--help"], capture_output=True, text=True, timeout=120, check=False, cwd=str(self.tmp))
        self.assertEqual(ok.returncode, 0, ok.stderr)
        resolved = subprocess.run([str(self.venv_py.resolve()), "-I", "-m", "bootstrap.cli_main", "--help"], capture_output=True, text=True, timeout=120, check=False, cwd=str(self.tmp))
        self.assertTrue(resolved.returncode != 0 and "ModuleNotFoundError" in resolved.stderr, resolved.stderr[-500:])


_LOCK_CHILD = """
import os, sys, time
sys.path.insert(0, sys.argv[1])
from pathlib import Path
import apps.autopilot.binder_organizer as bo
real_scan = bo.scan_target_project
def timed_scan(ws):
    start = time.time(); time.sleep(0.3); out = real_scan(ws); print(os.getpid(), start, time.time(), flush=True); return out
bo.scan_target_project = timed_scan
bo.AutopilotOrganizer(Path(sys.argv[2]), cpu_mode="balanced").apply_staged_autofixes()
"""


class TestReentrantBinderSynthesisLock(unittest.TestCase):
    def setUp(self) -> None:
        self.ws = _tmpdir(self) / "ws"
        self.ws.mkdir()
        self.base = self.ws / ".nomos42_data" / "autopilot"
        self.lock_path = str(self.base / bo.BINDER_LOCK_NAME)

    def _run_with_timeout(self, fn, timeout: float = 240.0) -> list[object]:
        box: list[object] = []
        th = threading.Thread(target=lambda: box.append(fn()), daemon=True)
        th.start()
        th.join(timeout)
        self.assertFalse(th.is_alive(), "nested binder lock self-deadlocked")
        return box

    def test_nested_same_thread_entries_open_the_lock_file_once(self) -> None:
        real_open, opened = os.open, []

        def nested() -> int:
            with mock.patch.object(bo.os, "open", lambda path, *a, **k: opened.append(str(path)) or real_open(path, *a, **k)):
                with bo.binder_synthesis_lock(self.ws, self.base), bo.binder_synthesis_lock(self.ws, self.base), bo.binder_synthesis_lock(self.ws, self.base):
                    return bo._LOCK_STATE.depths[self.lock_path]

        self.assertEqual(self._run_with_timeout(nested), [3])
        self.assertEqual(opened, [self.lock_path])
        if sys.platform != "win32": self.assertEqual(oct(os.lstat(self.lock_path).st_mode), "0o100600")  # POSIX 0600

    def test_lock_is_released_after_exception(self) -> None:
        with self.assertRaises(RuntimeError), bo.binder_synthesis_lock(self.ws, self.base):
            raise RuntimeError("boom")
        self.assertNotIn(self.lock_path, getattr(bo._LOCK_STATE, "depths", {}))

        def reacquire() -> bool:
            with bo.binder_synthesis_lock(self.ws, self.base):
                return True

        self.assertEqual(self._run_with_timeout(reacquire, 10.0), [True])

    @unittest.skipIf(os.name == "nt", "flock is POSIX-only")
    def test_symlinked_lock_file_is_refused(self) -> None:
        self.base.mkdir(parents=True)
        (self.ws / "elsewhere").write_text("x", encoding="utf-8")
        os.symlink(self.ws / "elsewhere", self.lock_path)
        with self.assertRaises(OSError), bo.binder_synthesis_lock(self.ws, self.base):
            pass

    @unittest.skipIf(os.name == "nt", "flock is POSIX-only")
    def test_concurrent_processes_never_overlap_synthesis(self) -> None:
        import fcntl

        with bo.binder_synthesis_lock(self.ws, self.base):
            fd = os.open(self.lock_path, os.O_RDWR)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(fd)
        cmd = [sys.executable, "-I", "-B", "-c", _LOCK_CHILD, str(ROOT), str(self.ws)]
        procs = [subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(2)]
        spans = []
        for proc in procs:
            out, err = proc.communicate(timeout=240)
            self.assertEqual(proc.returncode, 0, err[-2000:])
            spans += [(float(a), float(b), pid) for pid, a, b in (line.split() for line in out.splitlines())]
        spans.sort()
        self.assertGreaterEqual(len({pid for _, _, pid in spans}), 2)
        for (_, end_a, _), (start_b, _, _) in zip(spans, spans[1:]):
            self.assertLessEqual(end_a, start_b, f"synthesis sections overlapped across processes: {spans}")

    def test_apply_staged_autofixes_nests_build_without_deadlock(self) -> None:
        org = bo.AutopilotOrganizer(self.ws, cpu_mode="balanced")
        summary = self._run_with_timeout(org.apply_staged_autofixes)[0]["organizer"]
        self.assertEqual(summary["status"], "SCAN_COMPLETE")
        self.assertTrue(summary["binder_deliverables"])
        self.assertTrue(self._run_with_timeout(org.build_auditor_pack_zip_bytes)[0].startswith(b"PK"))
        cls = next(n for n in ast.parse(Path(bo.__file__).read_text(encoding="utf-8")).body if isinstance(n, ast.ClassDef) and n.name == "AutopilotOrganizer")
        for fn in (n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name in ("build_full_audit_binder", "apply_staged_autofixes", "build_auditor_pack_zip_bytes")):
            self.assertIn("with self._binder_synthesis_lock():", ast.unparse(fn), fn.name)
            self.assertNotIn("with _SYNTHESIS_LOCK:", ast.unparse(fn), fn.name)


def _png(blob: bytes) -> tuple[int, int, int, int, bytes]:
    assert blob[:8] == bundle.PNG_MAGIC
    off, head, idat = 8, b"", b""
    while off < len(blob):
        ln, tag = struct.unpack(">I4s", blob[off:off + 8])
        data, crc = blob[off + 8:off + 8 + ln], struct.unpack(">I", blob[off + 8 + ln:off + 12 + ln])[0]
        assert zlib.crc32(tag + data) & 0xFFFFFFFF == crc, tag
        head, idat, off = (data if tag == b"IHDR" else head), idat + (data if tag == b"IDAT" else b""), off + 12 + ln
    return (*struct.unpack(">IIBB", head[:10]), zlib.decompress(idat))


def _embedded_pngs(name: str, blob: bytes) -> dict[str, bytes]:
    if name.endswith(".png"):
        return {"png": blob}
    out: dict[str, bytes] = {}
    if name.endswith(".icns"):
        assert (blob[:4], struct.unpack(">I", blob[4:8])[0]) == (b"icns", len(blob))
        off = 8
        while off < len(blob):
            tag, ln = blob[off:off + 4].decode("ascii"), struct.unpack(">I", blob[off + 4:off + 8])[0]
            out[tag], off = blob[off + 8:off + ln], off + ln
        return out
    assert struct.unpack("<HHH", blob[:6])[:2] == (0, 1)
    for i in range(struct.unpack("<H", blob[4:6])[0]):
        w, h, _, _, planes, bpp, size, offset = struct.unpack("<BBBBHHII", blob[6 + 16 * i:22 + 16 * i])
        assert (planes, bpp) == (1, 32) and (w or 256, h or 256) == _png(blob[offset:offset + size])[:2]
        out[f"ico{w or 256}"] = blob[offset:offset + size]
    return out


class TestTauriIconsAndConfigParity(unittest.TestCase):
    def test_committed_icons_match_deterministic_generator(self) -> None:
        out = _tmpdir(self)
        digests = bundle.build_tauri_icon_set(out)
        self.assertEqual(digests, bundle.build_tauri_icon_set(_tmpdir(self)))
        for name in digests:  # pixel equality, not byte equality: zlib builds may compress the same rows differently
            with self.subTest(icon=name):
                path = ICONS / name
                self.assertTrue(path.is_file() and not path.is_symlink())
                got, want = (_embedded_pngs(name, b.read_bytes()) for b in (path, out / name))
                self.assertEqual({k: _png(v) for k, v in got.items()}, {k: _png(v) for k, v in want.items()})

    def test_png_icns_ico_headers(self) -> None:
        sizes = {name: {k: _png(v)[:4] for k, v in _embedded_pngs(name, (ICONS / name).read_bytes()).items()}
                 for name in ("32x32.png", "128x128@2x.png", "icon.icns", "icon.ico")}
        self.assertEqual(sizes, {"32x32.png": {"png": (32, 32, 8, 6)}, "128x128@2x.png": {"png": (256, 256, 8, 6)},
                                 "icon.icns": {"ic07": (128, 128, 8, 6), "ic08": (256, 256, 8, 6)},
                                 "icon.ico": {"ico32": (32, 32, 8, 6), "ico256": (256, 256, 8, 6)}})

    def test_symlinked_icons_dir_is_refused(self) -> None:
        os.symlink(tmp := _tmpdir(self), tmp / "link")
        self.assertRaises(ValueError, bundle.build_tauri_icon_set, tmp / "link")

    def test_both_configs_list_every_icon_and_stay_identical(self) -> None:
        outer = json.loads((ROOT / "apps/desktop_shell/tauri.conf.json").read_text(encoding="utf-8"))
        inner = json.loads((ROOT / "apps/desktop_shell/src-tauri/tauri.conf.json").read_text(encoding="utf-8"))
        want = ["icons/32x32.png", "icons/icon.png", "icons/128x128@2x.png", "icons/icon.icns", "icons/icon.ico"]
        for conf in (outer, inner):
            self.assertEqual(conf["bundle"]["icon"], want)
            self.assertTrue(conf["app"]["security"]["csp"].endswith("; form-action 'self'"))
            for rel in want:
                self.assertTrue((ROOT / "apps/desktop_shell/src-tauri" / rel).is_file(), rel)
        self.assertEqual((outer["build"].pop("frontendDist"), inner["build"].pop("frontendDist")), ("../command_center/static", "../../command_center/static"))
        self.assertEqual(outer, inner)


class TestSignedUpdaterVerifier(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from bootstrap.authority_signer import generate_private_pem, public_point_from_pem, sign_with_pem

        cls._tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._tmp.cleanup)
        ws = Path(cls._tmp.name)
        pem, other = generate_private_pem(ws), generate_private_pem(ws)
        cls.pub, cls.other_pub = ({"alg": "ES256", "qx": x, "qy": y} for x, y in (public_point_from_pem(ws, k) for k in (pem, other)))
        cls.signer = staticmethod(lambda m: sign_with_pem(ws, pem, m))
        cls.blob, cls.url = b"compliahead-studio-23.1.0.app.tar.gz bytes", "https://releases.compliahead.org/23.1.0/CompliAhead.app.tar.gz"
        cls.manifest = uv.build_latest_json("23.1.0", "2026-10-31T00:00:00Z", "notes", {"darwin-aarch64": (cls.url, cls.blob)}, cls.signer)

    def test_valid_update_verifies_and_manifest_is_deterministic_shape(self) -> None:
        res = uv.verify_update(self.manifest, "darwin-aarch64", self.blob, "23.0.0", self.pub)
        self.assertEqual((res["status"], res["to_version"]), ("UPDATE_VERIFIED", "23.1.0"))
        self.assertEqual(sorted(doc := json.loads(self.manifest)), ["notes", "platforms", "pub_date", "version"])
        self.assertEqual(json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n", self.manifest)

    def _rejects(self, code: str, **kw) -> None:
        args = {"manifest_text": self.manifest, "platform": "darwin-aarch64", "artifact": self.blob, "current_version": "23.0.0", "authority_pub": self.pub, **kw}
        with self.assertRaises(uv.UpdaterVerificationError) as ctx:
            uv.verify_update(**args)
        self.assertIn(code, str(ctx.exception))

    def _mutated(self, fn) -> str:
        return json.dumps((doc := json.loads(self.manifest), fn(doc))[0])

    def test_tamper_downgrade_and_plaintext_are_rejected(self) -> None:
        self._rejects("DIGEST_MISMATCH", artifact=self.blob + b"x")
        self._rejects("SIGNATURE_INVALID", authority_pub=self.other_pub)
        self._rejects("SIGNATURE_INVALID", manifest_text=self._mutated(lambda d: d["platforms"]["darwin-aarch64"].update(url=self.url + "2")))
        self._rejects("SIGNATURE_INVALID", manifest_text=self._mutated(lambda d: d.update(version="23.2.0")))
        self._rejects("NOT_HTTPS", manifest_text=self._mutated(lambda d: d["platforms"]["darwin-aarch64"].update(url="http" + self.url[5:])))
        self._rejects("NOT_HTTPS", manifest_text=self._mutated(lambda d: d["platforms"]["darwin-aarch64"].update(url="https://user@" + self.url[8:])))
        self._rejects("DOWNGRADE", current_version="23.1.0")
        self._rejects("DOWNGRADE", current_version="24.0.0")
        self._rejects("PLATFORM_MISSING", platform="linux-x86_64")
        self._rejects("NOT_JSON", manifest_text="{")
        self._rejects("INVALID_SEMVER", current_version="23.0")
        self._rejects("DUPLICATE_KEY", manifest_text=self.manifest.replace('"version"', '"version": "99.0.0", "version"', 1))
        self._rejects("NOT_HTTPS", manifest_text=self._mutated(lambda d: d["platforms"]["darwin-aarch64"].update(url=self.url.replace("/23.1.0/", "\\\\x/"))))
        self._rejects("AUTHORITY_PUB_INVALID", authority_pub={k: v for k, v in self.pub.items() if k != "alg"})
        with self.assertRaises(uv.UpdaterVerificationError):
            uv.build_latest_json("23.1.0", "", "", {"darwin-aarch64": ("http" + self.url[5:], self.blob)}, self.signer)

    def test_semver_precedence(self) -> None:
        order = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.10.0"]
        for lo, hi in zip(order, order[1:]):
            self.assertTrue(uv.semver_is_newer(hi, lo), (hi, lo))
            self.assertFalse(uv.semver_is_newer(lo, hi), (lo, hi))
        for bad in ("01.0.0", "1.0", "v1.0.0", "1.0.0-", "1.0.0+build"):
            with self.assertRaises(uv.UpdaterVerificationError):
                uv.parse_semver(bad)


class TestEntitlementsAndPlaintextTransport(unittest.TestCase):
    def test_entitlements_parse_and_carry_no_dtd_url(self) -> None:
        for rel, must_true in (("apps/desktop_shell/entitlements.macos.plist", "com.apple.security.network.client"),
                               ("apps/verification/macos_desktop/Entitlements.plist", "com.apple.security.device.camera")):
            self.assertNotIn(b"http", raw := (ROOT / rel).read_bytes())
            doc = plistlib.loads(raw)
            self.assertEqual((doc[must_true], doc["com.apple.security.app-sandbox"]), (True, False))

    def test_lane_files_hold_only_loopback_plaintext_urls(self) -> None:
        for rel in ("apps/autopilot/service_manifests.py", "apps/autopilot/binder_organizer.py", "apps/desktop_shell/updater_verifier.py",
                    "apps/desktop_shell/tauri.conf.json", "apps/desktop_shell/src-tauri/tauri.conf.json", "scripts/build_macos_app_bundle.py",
                    "patches/apply_protected_wiring.py", "apps/desktop_shell/src-tauri/src/shell_process.rs", "apps/verification/macos_desktop/NomosVerifierApp.swift"):
            hosts = re.findall("http" + r":/" + r"/([^/\s\"';:]+)", (ROOT / rel).read_text(encoding="utf-8"))
            self.assertEqual([h for h in hosts if h not in ("localhost", "127.0.0.1")], [], rel)


class TestProtectedWiringAuthoritySigner(unittest.TestCase):
    def test_import_leaves_umask_and_main_sets_it(self) -> None:
        tree = ast.parse((ROOT / "patches/apply_protected_wiring.py").read_text(encoding="utf-8"))
        top = [n for n in tree.body if not isinstance(n, (ast.FunctionDef, ast.ClassDef, ast.If))]
        self.assertFalse([c for s in top for c in ast.walk(s) if isinstance(c, ast.Call) and getattr(c.func, "attr", "") == "umask"])
        main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
        self.assertIn("os.umask(63)", ast.unparse(main))

    def test_enrolled_workspace_needs_matching_signer_before_any_write(self) -> None:
        from bootstrap.authority_signer import generate_private_pem, public_point_from_pem, sign_with_pem
        from engine.p256_verify import p256_key_id, write_authority_pub

        ws = _tmpdir(self)
        pem, other = generate_private_pem(ws), generate_private_pem(ws)
        qx, qy = public_point_from_pem(ws, pem)
        wiring.authority_pub_path(ws).parent.mkdir(parents=True)
        write_authority_pub(wiring.authority_pub_path(ws), {"alg": "ES256", "qx": qx, "qy": qy, "key_id": p256_key_id(qx, qy), "store": "external"})
        once: list[bytes] = []  # passes the preflight, then fails at the seal (a cancelled second Keychain prompt)
        flaky = lambda m: sign_with_pem(ws, pem, m) if not once.append(m) and len(once) == 1 else (_ for _ in ()).throw(PermissionError("cancelled"))  # noqa: E731
        for kwargs, exc in (({}, PermissionError), ({"authority_signer": "x"}, TypeError),
                            ({"authority_signer": lambda m: sign_with_pem(ws, other, m)}, PermissionError), ({"authority_signer": flaky}, PermissionError)):
            with self.subTest(kwargs=sorted(kwargs)), self.assertRaises(exc):
                wiring.apply_protected_wiring(ws, **kwargs)
            self.assertFalse((ws / "engine/integrity_ledger.py").exists() or (ws / "nomos").exists())
        res = wiring.apply_protected_wiring(ws, authority_signer=lambda m: sign_with_pem(ws, pem, m))
        self.assertEqual((res["status"], res["anchor"]["authority_key_id"]), ("WIRING_APPLIED_AND_SEALED", p256_key_id(qx, qy)))

    def test_authority_key_reader_refuses_unsafe_files(self) -> None:
        ws, outside = _tmpdir(self), _tmpdir(self)
        key = outside / "k.pem"
        key.write_bytes(b"-----BEGIN EC PRI" + b"VATE KEY-----\nAA==\n-----END EC PRI" + b"VATE KEY-----\n")
        if sys.platform != "win32":
            os.chmod(key, 0o644); self.assertRaises(PermissionError, wiring.read_authority_key_pem, key, ws)
        os.chmod(key, 0o600)
        self.assertIn(b"PRIVATE KEY-----", wiring.read_authority_key_pem(key, ws))
        os.symlink(key, outside / "link.pem")
        self.assertRaises(OSError, wiring.read_authority_key_pem, outside / "link.pem", ws)
        shutil.copyfile(key, ws / "k.pem")
        self.assertRaises(PermissionError, wiring.read_authority_key_pem, ws / "k.pem", ws)
        self.assertRaises(OSError, wiring.read_authority_key_pem, Path(str(ws).upper()) / "k.pem", ws)  # APFS case alias

    def test_cli_verify_only_missing_key_value_and_unenrolled_needs_no_signer(self) -> None:
        self.assertEqual(wiring.apply_protected_wiring(_tmpdir(self))["status"], "WIRING_APPLIED_AND_SEALED")
        ok = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "patches/apply_protected_wiring.py"), "--verify-only"], capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertTrue(json.loads(ok.stdout)["valid"])
        with mock.patch.object(sys, "stderr", new=open(os.devnull, "w", encoding="utf-8")) as sink:
            self.addCleanup(sink.close)
            self.assertEqual(wiring.main(["--authority-key"]), 2)


@unittest.skipUnless(shutil.which("cargo") and any((Path(os.environ.get("CARGO_HOME") or (Path.home() / ".cargo")) / "registry" / "cache").glob("*/*.crate")), "cargo or offline registry cache unavailable")
class TestTauriCargoSuite(unittest.TestCase):
    def test_cargo_test_offline_passes(self) -> None:
        target = os.environ.get("CARGO_TARGET_DIR") or self.enterContext(tempfile.TemporaryDirectory(prefix="compliahead_cargo_"))
        cmd = ["cargo", "test", "--offline", "--manifest-path", str(ROOT / "apps/desktop_shell/src-tauri/Cargo.toml"), "--target-dir", target]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=1200, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr[-3000:])
        self.assertRegex(proc.stdout, r"test result: ok\. [1-9][0-9]* passed; 0 failed")


@unittest.skipUnless(sys.platform == "darwin" and Path("/usr/bin/swiftc").is_file(), "macOS swiftc is required")
class TestMacosVerifierSelfTest(unittest.TestCase):
    def test_self_test_json_reports_keychain_status(self) -> None:
        res = bundle.build_macos_verifier_app_bundle(_tmpdir(self) / "dist")
        self.assertEqual(res["status"], "MACOS_APP_BUNDLE_BUILT")
        self.assertIs(res["selftest"]["cryptokit_p256_ready"], True)
        self.assertIn(res["selftest"]["guardian_keychain_status"], {"DATA_PROTECTION_KEYCHAIN", "UNENTITLED_LOCAL_KEYCHAIN_FALLBACK", "KEYCHAIN_ERROR"})

