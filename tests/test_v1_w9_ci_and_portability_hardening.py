#!/usr/bin/env python3
"""Wave-9 regression suite: GitHub CI runner portability, Node-24 action SHAs, lock padding, and release hardening.

Run: `/opt/homebrew/bin/python3 -I tests/test_v1_w9_ci_and_portability_hardening.py -v`. Conformity: NOT CLAIMED.
"""

from __future__ import annotations

import importlib.util
import json
import ntpath
import os
import posixpath
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT, sys.dont_write_bytecode = Path(__file__).resolve().parents[1], True
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.autopilot import os_service  # noqa: E402
from apps.verification import guardian_enrollment_gate as gate  # noqa: E402
from bootstrap import brand_extended_surfaces, brand_loader, fs_file_lock  # noqa: E402
from engine import hook_shell_and_payload as hsp  # noqa: E402
from scripts import category_b_desktop_notarize as notar, execute_signing_plan as esp, signing_plan_workspace as spw  # noqa: E402
from scripts.build_release_distributions import build_pep427_wheel  # noqa: E402

inferred_anger_or_yelling: bool = False

CI = ROOT / ".github/workflows/compliahead-ci.yml"
RELEASE = ROOT / ".github/workflows/compliahead-release.yml"
SWIFT_IOS = ROOT / "apps/verification/ios_companion/NomosMobileApp.swift"


class TestWave9CiAndPortabilityHardening(unittest.TestCase):
    def test_01_approve_python_normalizes_samefile_and_framework_python_rejecting_decoys(self) -> None:
        minor_name = f"python{sys.version_info.major}.{sys.version_info.minor}"
        with tempfile.TemporaryDirectory(prefix="w9_py3_") as tmp:
            bin_dir = Path(tmp) / "My Bin"
            bin_dir.mkdir()
            real_target = Path(tmp) / "real_bin"
            decoy_target = Path(tmp) / "decoy"
            real_target.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            decoy_target.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(real_target, 0o755)
            os.chmod(decoy_target, 0o755)
            bare = bin_dir / "python"
            py3 = bin_dir / "python3"
            py3_minor = bin_dir / minor_name
            try:
                os.symlink(real_target, bare)
                os.symlink(decoy_target, py3)
                os.symlink(real_target, py3_minor)
            except OSError as exc:
                self.skipTest(f"symlinks unavailable: {exc}")
            with mock.patch.object(gate.sys, "executable", str(bare)), mock.patch.object(gate, "_is_posix_runtime", return_value=True):
                resolved = gate._approve_python_executable()
                self.assertEqual(Path(resolved).name, minor_name)
                cmd = gate.approve_command(Path("/Users/me/O'Brien Project"), "TKT-ABCD1234EF56")
                tokens = shlex.split(cmd)
                self.assertEqual(Path(tokens[1]).name, minor_name)
            py3_minor.unlink()
            with mock.patch.object(gate.sys, "executable", str(bare)), mock.patch.object(gate, "_is_posix_runtime", return_value=True):
                self.assertEqual(gate._approve_python_executable(), str(bare))
            (bin_dir / minor_name).mkdir()
            with mock.patch.object(gate.sys, "executable", str(bare)), mock.patch.object(gate, "_is_posix_runtime", return_value=True):
                self.assertEqual(gate._approve_python_executable(), str(bare))
            fw_dir = Path(tmp) / "Python.framework" / "Versions" / "3.12"
            fw_exe = fw_dir / "Resources" / "Python.app" / "Contents" / "MacOS" / "Python"
            fw_bin = fw_dir / "bin"
            fw_exe.parent.mkdir(parents=True)
            fw_bin.mkdir(parents=True)
            fw_exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (fw_bin / minor_name).write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(fw_exe, 0o755)
            os.chmod(fw_bin / minor_name, 0o755)
            with mock.patch.object(gate.sys, "executable", str(fw_exe)), mock.patch.object(gate.sys, "prefix", str(fw_dir)), mock.patch.object(gate, "_is_posix_runtime", return_value=True):
                self.assertEqual(gate._approve_python_executable(), str(fw_bin / minor_name))
            with mock.patch.object(gate.sys, "executable", "python"), mock.patch.object(gate, "_is_posix_runtime", return_value=True):
                self.assertEqual(gate._approve_python_executable(), "python")
            with mock.patch.object(gate.sys, "executable", r"C:\Python312\python.exe"), mock.patch.object(gate, "_is_posix_runtime", return_value=False):
                self.assertEqual(gate._approve_python_executable(), r"C:\Python312\python.exe")

    @unittest.skipUnless(shutil.which("swift"), "swift is required")
    def test_02_swift_ios_pattern_positive_and_negative_vectors(self) -> None:
        text = SWIFT_IOS.read_text(encoding="utf-8")
        pattern = re.search(r'private let approveCommandPattern = .*?\\\\z"', text, re.S)
        helper = re.search(r"private func matches\(.*?\n}\n", text, re.S)
        self.assertIsNotNone(pattern)
        self.assertIsNotNone(helper)
        with tempfile.TemporaryDirectory(prefix="w9_swift_") as tmp:
            bin_dir = Path(tmp) / "O'Brien Bin"
            bin_dir.mkdir()
            real_py = Path(sys.executable).resolve()
            bare = bin_dir / "python"
            py3_minor = bin_dir / f"python{sys.version_info.major}.{sys.version_info.minor}"
            os.symlink(real_py, bare)
            os.symlink(real_py, py3_minor)
            with mock.patch.object(gate.sys, "executable", str(bare)), mock.patch.object(gate, "_is_posix_runtime", return_value=True):
                cmd_apostrophe = gate.approve_command(Path("/Users/me/O'Brien Workspace"), "TKT-998877665544")
            proc_sub = subprocess.check_output(
                [str(bare), "-I", "-B", "-c", "import sys; sys.path.insert(0, '.'); from apps.verification.guardian_enrollment_gate import approve_command; from pathlib import Path; print(approve_command(Path('.').resolve(), 'TKT-998877665544'))"],
                cwd=str(ROOT),
                text=True,
                timeout=30,
            ).strip()
            cases = [
                (cmd_apostrophe, True),
                (proc_sub, True),
                ("COMPLIAHEAD_ROOT=/x compliahead approve TKT-1", True),
                ("COMPLIAHEAD_ROOT=/x ./python3 -I /x/compliahead approve TKT-1", False),
                ("COMPLIAHEAD_ROOT=/x './python3' -I /x/compliahead approve TKT-1", False),
                ("COMPLIAHEAD_ROOT=/x /usr/bin/python -I /x/compliahead approve TKT-1", False),
                ("COMPLIAHEAD_ROOT=/x python3 -I ./compliahead approve TKT-1", False),
                ("COMPLIAHEAD_ROOT=/x /usr/bin/python3 -I /x/compliahead reject TKT-1", False),
                ("COMPLIAHEAD_ROOT=/x /usr/bin/python3 /x/compliahead approve TKT-1", False),
                ("COMPLIAHEAD_ROOT=/x /usr/bin/python3 -I /x/compliahead approve TKT-1;id", False),
                ("COMPLIAHEAD_ROOT=/x /usr/bin/python3 -I /x/compliahead approve TKT-1\n", False),
            ]
            lit = lambda s: '"' + "".join(f"\\u{{{ord(ch):x}}}" for ch in s) + '"'  # noqa: E731
            calls = "".join(f"print(matches({lit(cmd)}, approveCommandPattern))\n" for cmd, _ in cases)
            swift_path = Path(tmp) / "check.swift"
            swift_path.write_text(f"import Foundation\n{pattern.group(0)}\n{helper.group(0)}\n{calls}", encoding="utf-8")
            proc = subprocess.run(["swift", str(swift_path)], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=180, check=False, cwd=tmp, env={**os.environ, "CLANG_MODULE_CACHE_PATH": tmp})
            self.assertEqual(proc.returncode, 0, proc.stderr[-1500:])
            self.assertEqual(proc.stdout.split(), [str(ok).lower() for _, ok in cases])

    def test_03_ci_workflow_disk_cleanup_cargo_fetch_windows_checks_and_node24(self) -> None:
        ci = CI.read_text(encoding="utf-8")
        self.assertNotRegex(ci, r"\brm -r|\brm -Rf|\brm --recursive")
        for needle in (
            'PYTHONDONTWRITEBYTECODE: "1"',
            'PYTHONFAULTHANDLER: "1"',
            "timeout-minutes: 30",
            "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
            "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
            "Free runner disk space above 25 GiB circuit breaker (Linux)",
            'sudo find "${dir}" -mindepth 1 -delete || true',
            '[ "${avail_kb}" -ge 26214400 ]',
            "cargo fetch --locked --manifest-path apps/desktop_shell/src-tauri/Cargo.toml",
            "python -I -B -m unittest discover -s tests -v",
            "Free runner disk space above 25 GiB circuit breaker (Windows)",
            'rmdir /s /q',
            "if ($free -lt 25GB -or $tempFree -lt 25GB)",
            "$ErrorActionPreference = 'Stop'",
            "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }",
            "raise SystemExit(0 if verify_manifest_parity()['parity_verified'] else 1)",
            "Intake cross-vendor audit receipts on Windows",
        ):
            self.assertIn(needle, ci)

    def test_04_release_workflow_disk_cleanup_locked_cargo_gates_and_node24(self) -> None:
        rel = RELEASE.read_text(encoding="utf-8")
        self.assertNotRegex(rel, r"\brm -r|\brm -Rf|\brm --recursive")
        self.assertNotIn("bundle/rpm/*.rpm", rel)
        self.assertNotIn("TAURI_SIGNING_PUBLIC_KEY_B64", rel.split("Store-submission preflight", 1)[1].split("Stage distributions", 1)[0])
        self.assertEqual(rel.count("Seed public template beliefs"), 1)
        for needle in (
            'PYTHONDONTWRITEBYTECODE: "1"',
            'PYTHONFAULTHANDLER: "1"',
            "timeout-minutes: 45",
            "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
            "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
            "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
            "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
            "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8",
            "dtolnay/rust-toolchain@e3de266d830a87de7ef0d2a8fd0427848d6e58f1",
            "pypa/gh-action-pypi-publish@7245906fb61fa33a13554f9d5fb856fe61758086",
            "python -I ./compliahead oracles",
            "python -I ./compliahead clean-room-verify",
            'cargo install tauri-cli --version "2.2.7" --locked',
            "cargo fetch --locked",
            'APPIMAGE_EXTRACT_AND_RUN: "1"',
            "-- --locked",
            "-exec cp -t release-dist {} +",
            "-exec cp -t release-files {} +",
            'test "$(find release-dist -maxdepth 1 -type f | wc -l)" -eq 13',
        ):
            self.assertIn(needle, rel)
        self.assertLess(rel.index("cargo fetch --locked"), rel.index("-- --locked"))

    def test_05_cargo_test_skips_cleanly_on_missing_empty_or_bare_cache(self) -> None:
        for mode in ("missing", "empty_cache", "bare_index_dir"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(prefix="w9_cold_cargo_") as tmp:
                if mode == "empty_cache":
                    (Path(tmp) / "registry" / "cache").mkdir(parents=True)
                elif mode == "bare_index_dir":
                    (Path(tmp) / "registry" / "cache" / "index.crates.io-stub").mkdir(parents=True)
                env = {**os.environ, "CARGO_HOME": tmp}
                proc = subprocess.run(
                    [sys.executable, "-I", "-B", "-c", "import sys, unittest; sys.path.insert(0, '.'); s = unittest.defaultTestLoader.loadTestsFromName('tests.test_v1_lane1_desktop_and_daemon.TestTauriCargoSuite'); r = unittest.TextTestRunner(verbosity=2).run(s); sys.exit(0 if r.wasSuccessful() else 1)"],
                    cwd=str(ROOT),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("skipped 'cargo or offline registry cache unavailable'", proc.stderr + proc.stdout)

    def test_06_resolve_portable_python_avoids_windowsapps_and_requires_exe_on_nt(self) -> None:
        self.assertTrue(brand_loader._is_usable_python(sys.executable))
        self.assertRegex("python3.13t", brand_loader._SAFE_PY_BASENAME_RE)
        with tempfile.TemporaryDirectory(prefix="w9_win_py_") as tmp:
            extless = Path(tmp) / "python3"
            extless.write_text("", encoding="utf-8")
            with mock.patch.object(brand_loader.os, "name", "nt"):
                self.assertFalse(brand_loader._is_usable_python(extless))
                self.assertFalse(brand_loader._is_usable_python("/mnt/c/Users/r/AppData/Local/Microsoft/WindowsApps/python3.exe"))
        with mock.patch.dict(os.environ, {"COMPLIAHEAD_PYTHON": "", "NOMOS_PYTHON": ""}, clear=False):
            resolved = brand_loader.resolve_portable_python()
        self.assertEqual(resolved, sys.executable)

    def test_07_wheel_sanitizes_seeded_charter_hash(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w9_wheel_") as tmp:
            ws = Path(tmp).resolve() / "ws"
            shutil.copytree(ROOT / "bootstrap", ws / "bootstrap")
            shutil.copytree(ROOT / "engine", ws / "engine")
            (ws / "governance").mkdir()
            for fname in ("AIMS_AND_GDPR_CHARTER.json", "REQUIREMENTS_LOCK.json", "brand_tokens.json"):
                shutil.copyfile(ROOT / "governance" / fname, ws / "governance" / fname)
            shutil.copytree(ROOT / "governance/templates", ws / "governance/templates")
            for f in ("pyproject.toml", "README.md", "LICENSE", "THIRD_PARTY_NOTICES.md", "PRIVACY.md", "TERMS.md", "SECURITY.md", "AI_DISCLOSURE.md"):
                shutil.copyfile(ROOT / f, ws / f)
            ch_p = ws / "governance/AIMS_AND_GDPR_CHARTER.json"
            ch = json.loads(ch_p.read_text("utf-8"))
            ch["upstream_constitutional_bindings"]["core_values_master_sha256"] = "a" * 64
            ch_p.write_text(json.dumps(ch, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
            dist_dir = Path(tmp).resolve() / "dist"
            dist_dir.mkdir()
            whl = Path(build_pep427_wheel(ws, dist_dir)["wheel_path"])
            with zipfile.ZipFile(whl) as zf:
                self.assertNotIn("governance/CORE-VALUES-MASTER.md", zf.namelist())
                bundled_ch = json.loads(zf.read("governance/AIMS_AND_GDPR_CHARTER.json").decode("utf-8"))
            self.assertEqual(bundled_ch["upstream_constitutional_bindings"]["core_values_master_sha256"], "")

    def test_08_lock_fd_pads_zero_byte_lockfile_for_windows_msvcrt(self) -> None:
        calls: list[tuple[int, int, int]] = []
        fake_msvcrt = type("_FakeMsvcrt", (), {"LK_NBLCK": 1, "LK_UNLCK": 2, "locking": staticmethod(lambda fd, mode, size: calls.append((fd, mode, size)))})
        with tempfile.TemporaryDirectory(prefix="w9_lockfd_") as tmp:
            lp = Path(tmp) / "raw.lock"
            fd = os.open(lp, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                with mock.patch.object(fs_file_lock, "msvcrt", fake_msvcrt), mock.patch.object(fs_file_lock, "fcntl", None):
                    with fs_file_lock.lock_fd(fd, timeout_sec=1.0):
                        self.assertEqual(os.fstat(fd).st_size, 1)
            finally:
                os.close(fd)
            self.assertEqual(lp.read_bytes(), b"\0")
            self.assertEqual([m for _, m, _ in calls], [1, 2])

    def test_09_brand_extended_surfaces_works_without_o_nofollow_and_refuses_symlinks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w10_bes_") as tmp:
            ws = Path(tmp).resolve()
            (ws / "sub").mkdir()
            target = ws / "sub" / "real.txt"
            target.write_text("ok", encoding="utf-8")
            link = ws / "sub" / "link.txt"
            try:
                os.symlink(target, link)
            except OSError as exc:
                self.skipTest(f"symlinks unavailable: {exc}")
            with mock.patch.object(brand_extended_surfaces.os, "O_NOFOLLOW", 0, create=True), mock.patch.object(brand_extended_surfaces.os, "O_NONBLOCK", 0, create=True):
                self.assertEqual(brand_extended_surfaces._read_single_link_file(ws, "sub/real.txt"), b"ok")
                self.assertIsNone(brand_extended_surfaces._read_single_link_file(ws, "sub/link.txt"))

    def test_10_os_service_blocks_private_var_folders_and_exact_disk_case_catches_collisions(self) -> None:
        with mock.patch.dict(os.environ, {"COMPLIAHEAD_DISABLE_OS_REGISTER": ""}, clear=False):
            self.assertEqual(os_service.os_registration_block_reason(Path("/opt/app"), cli_path=Path("/private/var/folders/zz/compliahead")), "EPHEMERAL_CODE_PATH")
        with tempfile.TemporaryDirectory(prefix="w10_case_") as tmp:
            base = Path(tmp).resolve()
            (base / "BUILD").mkdir()
            (base / "BUILD" / "InsideFile.txt").write_text("x", encoding="utf-8")
            fake_lexists = lambda p: p not in (str(base / "build"), str(base / "BUILD" / "insidefile.txt"))  # noqa: E731
            with mock.patch.object(spw.os.path, "lexists", side_effect=fake_lexists):
                self.assertFalse(spw.has_exact_disk_case(str(base / "build")))
                self.assertFalse(spw.has_exact_disk_case(str(base / "BUILD" / "insidefile.txt")))
                self.assertTrue(spw.has_exact_disk_case(str(base / "BUILD" / "InsideFile.txt")))

    def test_11_protected_target_and_signing_validators_handle_win32_separators(self) -> None:
        win_root = r"C:\Work\ISO-42001"
        spec = importlib.util.spec_from_file_location("_w10_staged_hsp", ROOT / "patches/staged/hook_shell_and_payload_w8.py")
        assert spec is not None and spec.loader is not None
        staged_hsp = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = staged_hsp
        try:
            spec.loader.exec_module(staged_hsp)
        finally:
            sys.modules.pop(spec.name, None)
        with (
            mock.patch.object(staged_hsp.os, "sep", "\\"),
            mock.patch.object(staged_hsp.os.path, "isabs", return_value=False),
            mock.patch.object(staged_hsp.os.path, "join", side_effect=lambda a, b: f"{a}\\{b}".lstrip("\\") if a else b),
            mock.patch.object(staged_hsp.os.path, "realpath", side_effect=lambda p: p.replace("/", "\\")),
        ):
            self.assertTrue(staged_hsp._protected_target("engine\\policy_gate.py", {win_root}, win_root))
            self.assertTrue(staged_hsp._protected_target(r"C:engine\policy_gate.py", {win_root}, win_root))
        self.assertTrue(hsp._protected_target("engine/policy_gate.py", {str(ROOT)}, str(ROOT)))
        win_dist, plan_app, plan_ent = r"C:\work\release-dist\build", r"C:\work\release-dist\build\App.app", r"C:\work\release-dist\build\ent.plist"
        with mock.patch.object(notar.os.path, "isabs", return_value=True), mock.patch.object(notar.os.path, "normpath", side_effect=lambda s: s), mock.patch.object(notar.os, "sep", "\\"):
            doc = notar.build_executable_signing_plan(win_dist, plan_app, "DevID", plan_ent, "prof", nested_code=[])
        self.assertEqual(doc["steps"][0]["argv"][0], "/usr/bin/codesign")
        real_posix_norm, real_nt_isabs, real_nt_norm = posixpath.normpath, ntpath.isabs, ntpath.normpath
        with (
            mock.patch.object(esp.os, "sep", "\\"),
            mock.patch.object(esp.os.path, "isabs", side_effect=lambda s: real_nt_isabs(s) or s.startswith("/")),
            mock.patch.object(esp.os.path, "normpath", side_effect=lambda s: real_posix_norm(s) if s.startswith("/") else real_nt_norm(s)),
            mock.patch.object(esp, "_is_link_free", return_value=True),
        ):
            self.assertEqual(esp._validate_argv(["/usr/bin/codesign", "--verify", plan_app], 0, win_dist), ["/usr/bin/codesign", "--verify", plan_app])
            esp._check_argv_shape(["/usr/bin/codesign", "--verify", plan_app], 0, win_dist)

    def test_12_win32_exe_norm_and_stepup_review_console_tty_patch(self) -> None:
        spec_h = importlib.util.spec_from_file_location("_w11_staged_hsp", ROOT / "patches/staged/hook_shell_and_payload_w8.py")
        spec_t = importlib.util.spec_from_file_location("_w11_staged_tty", ROOT / "patches/staged/stepup_review_v23_win32_tty.py")
        assert spec_h and spec_h.loader and spec_t and spec_t.loader
        mod_h, mod_t = importlib.util.module_from_spec(spec_h), importlib.util.module_from_spec(spec_t)
        sys.modules[spec_h.name], sys.modules[spec_t.name] = mod_h, mod_t
        try:
            spec_h.loader.exec_module(mod_h)
            spec_t.loader.exec_module(mod_t)
        finally:
            sys.modules.pop(spec_h.name, None)
            sys.modules.pop(spec_t.name, None)
        with mock.patch.object(mod_h.os, "name", "nt"):
            self.assertEqual(mod_h._norm(r"C:\Windows\System32\powershell.exe"), "powershell")
        src = (ROOT / "engine/stepup_review.py").read_text(encoding="utf-8")
        patched = mod_t.transform_stepup_review_win32_tty(src)
        self.assertIn("def _is_console_tty() -> bool:\n    if not sys.stdin.isatty():", patched)
        self.assertIn("def authorize_cli_governance_action(", patched)
        self.assertIn("if not _is_console_tty():", patched.split("def authorize_cli_governance_action(", 1)[1])
        self.assertEqual(mod_t.transform_stepup_review_win32_tty(patched), patched)
        with tempfile.TemporaryDirectory(prefix="w12_tty_") as tmp:
            p = Path(tmp) / "sr.py"
            p.write_text(patched, encoding="utf-8")
            sp = importlib.util.spec_from_file_location("_w12_sr", p)
            assert sp and sp.loader
            sr_mod = importlib.util.module_from_spec(sp)
            sys.modules[sp.name] = sr_mod
            try:
                sp.loader.exec_module(sr_mod)
                with mock.patch.object(sr_mod.sys, "platform", "win32"), mock.patch.object(sr_mod.sys.stdin, "isatty", return_value=True), mock.patch.object(sr_mod.os, "get_terminal_size", side_effect=OSError("no console")):
                    self.assertFalse(sr_mod._is_console_tty())
            finally:
                sys.modules.pop(sp.name, None)

    def test_13_confined_nt_eisdir_and_openssl_env_override(self) -> None:
        import errno
        from cloud import zk_crypto
        from platforms.agent_ecosystems import mcp_studio_assets as msa

        with tempfile.TemporaryDirectory(prefix="w11_msa_") as tmp:
            ws = Path(tmp).resolve()
            (ws / "dir").mkdir()
            with (
                mock.patch.object(msa.os, "name", "nt"),
                mock.patch.object(msa.os, "O_NOFOLLOW", 0, create=True),
                mock.patch.object(msa.os, "open", side_effect=OSError(errno.EISDIR, "is a dir")),
            ):
                with self.assertRaises(OSError) as cm:
                    msa._open_confined(ws, ("dir",))
                self.assertEqual(cm.exception.errno, errno.EISDIR)
            fake_ssl = ws / "openssl.exe"
            fake_ssl.write_text("stub", encoding="utf-8")
            with mock.patch.dict(os.environ, {"NOMOS42_OPENSSL_PATH": str(fake_ssl)}, clear=False):
                with mock.patch.object(zk_crypto.sys, "platform", "darwin"):
                    self.assertEqual(zk_crypto._openssl_bin(), zk_crypto.PINNED_OPENSSL)
                with mock.patch.object(zk_crypto.sys, "platform", "win32"):
                    self.assertEqual(zk_crypto._openssl_bin(), str(fake_ssl))

    def test_14_signing_tty_win32_non_console_fails_closed_and_cookie_cargo_lock(self) -> None:
        with (
            mock.patch.object(esp.sys, "platform", "win32"),
            mock.patch.object(esp.os, "get_terminal_size", side_effect=OSError("not a console")),
        ):
            with self.assertRaises(OSError):
                esp.read_tty_confirmation("confirm: ")
        cargo_lock = (ROOT / "apps/desktop_shell/src-tauri/Cargo.lock").read_text(encoding="utf-8")
        m = re.search(r'name = "cookie"\nversion = "([0-9.]+)"', cargo_lock)
        self.assertIsNotNone(m)
        ver = tuple(int(x) for x in m.group(1).split("."))  # type: ignore[union-attr]
        self.assertGreaterEqual(ver, (0, 18, 4))
        glib_vers = re.findall(r'name = "glib"\nversion = "([0-9.]+)"', cargo_lock)
        self.assertTrue(glib_vers)
        for raw_ver in glib_vers:
            self.assertGreaterEqual(tuple(int(x) for x in raw_ver.split(".")), (0, 20, 0))


if __name__ == "__main__":
    unittest.main()
