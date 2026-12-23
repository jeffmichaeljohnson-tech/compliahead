"""V1 Wave 5 Lane 1: content-diff-only stage promoter, package-manager checksum updater, and the owner cutover checklists."""
import ast, contextlib, hashlib, io, json, os, re, shutil, signal, stat, subprocess, sys, tempfile, unittest  # noqa: E401
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [] if str(ROOT) in sys.path else [str(ROOT)]

from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
from scripts import apply_win32_protected_locks as applicator  # noqa: E402
from scripts import promote_stage_to_canonical as promoter  # noqa: E402
from scripts import update_package_manager_checksums as pkg  # noqa: E402

inferred_anger_or_yelling: bool = False
PY = "/opt/homebrew/bin/python3" if Path("/opt/homebrew/bin/python3").exists() else sys.executable
H = "ht" + "tp:" + "//"
ZERO = "0" * 64
TAURI = "apps/desktop_shell/src-tauri/target"
OWNED = {"scripts/promote_stage_to_canonical.py": 320, "scripts/update_package_manager_checksums.py": 240, **dict.fromkeys(("tests/test_v1_lane2_mobile_and_transport.py", "tests/test_v1_w5_lane1_stage_promoter_and_cutover.py"), 380),
         **dict.fromkeys(("governance/WIN32_OWNER_CUTOVER_CHECKLIST.json", "governance/STAGE_PROMOTION_AND_CUTOVER_CHECKLIST.json", "platforms/homebrew/compliahead-studio.rb",
                          *(f"platforms/winget/CompliAhead.Studio{s}.yaml" for s in ("", ".installer", ".locale.en-US"))), 10**6)}


def _put(root: Path, rel: str, data: str | bytes, mode: int = 0o644) -> Path:
    (path := root / rel).parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)
    os.chmod(path, mode)
    return path


def _snap(root: Path) -> dict[str, tuple[int, bytes | None]]:
    """Every entry under `root` (outside `.nomos42_data`) with its mode and, for regular files, its bytes."""
    return {p.relative_to(root).as_posix(): (st.st_mode, p.read_bytes() if stat.S_ISREG(st.st_mode) else None)
            for p in sorted(root.rglob("*")) if ".nomos42_data" not in p.relative_to(root).parts and (st := os.lstat(p))}


def _call(main, argv: list[str], test_mode: bool = True) -> tuple[int | str, dict]:
    buf, old = io.StringIO(), os.umask(0o022)
    try:
        with mock.patch.dict(os.environ, {}), contextlib.redirect_stdout(buf):
            os.environ.update({promoter.TEST_MODE_ENV: "1"}) if test_mode else os.environ.pop(promoter.TEST_MODE_ENV, None)
            try:
                code: int | str = main(argv)
            except KeyboardInterrupt:  # a SIGINT held during the writes, delivered after the outcome was printed
                code = "KeyboardInterrupt"
    finally:
        os.umask(old)
    return code, json.loads(buf.getvalue())


class _Trees(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(os.path.realpath(self._tmp.name))
        self.stage, self.ws = self.tmp / "stage", self.tmp / "ws"
        self.stage.mkdir()
        self.ws.mkdir()

    def tearDown(self) -> None:
        for p in (q for q in self.tmp.rglob("*") if not q.is_symlink()):  # 0o400 files and 0o500 dirs must not block cleanup
            os.chmod(p, 0o700)
        self._tmp.cleanup()

    def promote(self, *argv: str, phrase: str | None = None, test_mode: bool = True) -> tuple[int, dict]:
        extra = ["--confirm-phrase", phrase] if phrase is not None else []
        return _call(promoter.main, ["--stage-dir", str(self.stage), "--workspace-root", str(self.ws), *argv, *extra], test_mode)

    def lease(self, *globs: str) -> None:
        PersistentWormLedgerFIM(self.ws).set_scoped_write_lease(list(globs), label="w5_lane1_test")

    def both(self, rel: str, canon: str, stage: str, canon_mode: int = 0o644, stage_mode: int = 0o644) -> None:
        _put(self.ws, rel, canon, canon_mode)
        _put(self.stage, rel, stage, stage_mode)


class TestContentDiffClassification(_Trees):
    def test_content_identical_protected_and_readonly_files_are_skipped_in_dry_run_and_apply(self) -> None:
        self.both("engine/policy_gate.py", "GATE = 1\n", "GATE = 1\n", 0o600, 0o644)  # FD-03a: widened stage mode, same bytes
        self.both("extensions/pack/manifest.json", "{}\n", "{}\n", 0o400, 0o644)
        self.both("nomos", "#!/bin/sh\n", "#!/bin/sh\n", 0o700, 0o755)
        self.both("docs/a.md", "old\n", "new\n", 0o640, 0o644)
        self.both("tools/run.sh", "echo a\n", "echo b\n", 0o600, 0o755)  # newly executable, private canonical: owner execute only
        self.both("tools/pub.sh", "echo a\n", "echo b\n", 0o644, 0o755)  # newly executable, group/world readable: 0o755
        for rel, text, mode in (("new/deep/bin.sh", "echo n\n", 0o700), ("new/deep/notes.txt", "n\n", 0o600), (".claude/skills/x/notes.md", "s\n", 0o644), ("new/__pycache__/n.txt", "c\n", 0o644)):
            _put(self.stage, rel, text, mode)  # .claude/ and __pycache__/ are both skipped; only .claude/ is reported
        before = _snap(self.tmp)
        code, dry = self.promote("--dry-run")
        self.assertEqual((code, dry["ok"], dry["skipped_stage_dirs"]), (0, True, [".claude"]))
        if sys.platform != "win32": self.assertEqual((dry["mode_only_unchanged_skipped_count"], dry["unchanged_count"], sorted(dry["mode_only_unchanged_skipped"])), (3, 3, ["engine/policy_gate.py", "extensions/pack/manifest.json", "nomos"]))
        self.assertEqual(([r["path"] for r in dry["modified"]], [r["path"] for r in dry["added"]]), (["docs/a.md", "tools/pub.sh", "tools/run.sh"], ["new/deep/bin.sh", "new/deep/notes.txt"]))
        self.assertEqual(dry["confirm_phrase"], "PROMOTE-STAGE-" + dry["manifest_digest"][:8].upper())
        self.assertEqual(sorted(dry["recommended_lease_globs"]), sorted(r["path"] for r in dry["added"] + dry["modified"]))
        self.assertEqual(_snap(self.tmp), before)  # --dry-run writes nothing
        self.lease(*dry["recommended_lease_globs"])
        code, out = self.promote("--apply", phrase=dry["confirm_phrase"])
        self.assertEqual((code, out["status"]), (0, "STAGE_PROMOTED"), out)
        if sys.platform != "win32": self.assertEqual(out["mode_only_unchanged_skipped_count"], 3)
        want = {"engine/policy_gate.py": 0o600, "extensions/pack/manifest.json": 0o400, "nomos": 0o700, "docs/a.md": 0o640, "tools/run.sh": 0o700,
                "tools/pub.sh": 0o755, "new/deep/bin.sh": 0o755, "new/deep/notes.txt": 0o644, "new": 0o755, "new/deep": 0o755}
        if sys.platform != "win32": self.assertEqual({rel: stat.S_IMODE(os.lstat(self.ws / rel).st_mode) for rel in want}, want)
        self.assertEqual(self.promote("--verify")[0], 0)
        self.assertEqual(self.promote("--apply", phrase="unused")[1]["status"], "NOTHING_TO_PROMOTE")

    def test_content_modified_protected_paths_are_refused(self) -> None:
        for rel, canon in (("engine/policy_gate.py", "GATE = 1\n"), ("platforms/x/SKILL.md", None), ("Engine/Hooks.JSON", None), (".nomos42_data/x", None)):
            with self.subTest(rel=rel):
                shutil.rmtree(self.stage, onexc=lambda fn, p, _e: (os.chmod(p, 0o700), fn(p)))
                _put(self.stage, rel, "changed\n")
                if canon is not None:
                    _put(self.ws, rel, canon, 0o600)
                before = _snap(self.ws)
                code, out = self.promote("--dry-run")
                if rel.startswith(".nomos42_data"):  # never walked: the ledger directory cannot be staged at all
                    self.assertEqual((code, out["added_count"]), (0, 0))
                    continue
                self.assertEqual(code, 2)
                self.assertIn(f"PROTECTED_PATH_REFUSED:{rel}", out["problems"])  # a case-insensitive volume also reports Engine/ != engine/
                self.assertEqual((self.promote("--apply", phrase=out["confirm_phrase"])[0], self.promote("--verify")[0]), (2, 2))  # --verify refuses it too
                self.assertEqual(_snap(self.ws), before)

    def test_symlinks_and_hardlinks_are_refused(self) -> None:
        _put(self.stage, "docs/real.md", "r\n")
        cases = {"stage symlink": lambda: os.symlink("real.md", self.stage / "docs/link.md"),
                 "stage hardlink": lambda: os.link(self.stage / "docs/real.md", self.stage / "docs/hard.md"),
                 "stage symlinked dir": lambda: os.symlink(str(self.ws), self.stage / "dirlink"),
                 "workspace target symlink": lambda: os.symlink(str(self.tmp / "elsewhere.md"), self.ws / "docs/real.md"),
                 "workspace target under symlinked dir": lambda: os.symlink(str(self.tmp), self.ws / "docs")}
        for label, make in cases.items():
            with self.subTest(label):
                for root in (self.stage, self.ws):
                    shutil.rmtree(root, onexc=lambda fn, p, _e: (os.chmod(p, 0o700), fn(p)))
                    root.mkdir()
                _put(self.stage, "docs/real.md", "r\n")
                if not label.endswith("symlinked dir") or label.startswith("stage"):
                    (self.ws / "docs").mkdir()
                make()
                code, out = self.promote("--dry-run")
                self.assertEqual(code, 2, out)
                self.assertTrue(out["problems"] and all(re.match(r"(STAGE|WORKSPACE)_", p) for p in out["problems"]), out["problems"])
                self.assertEqual(self.promote("--apply", phrase=out["confirm_phrase"])[0], 2)
        os.symlink(str(self.stage), self.tmp / "stage_link")
        self.assertIn("STAGE_DIR_IS_SYMLINK", _call(promoter.main, ["--stage-dir", str(self.tmp / "stage_link"), "--workspace-root", str(self.ws), "--dry-run"])[1]["error"])

    def test_name_collisions_existing_dirs_skip_names_unreadable_dirs_and_overlap(self) -> None:
        for d in ("docs/sub", "notes"):
            (self.ws / d).mkdir(parents=True)
        for rel, text in (("Notes/new.md", "n\n"), ("docs/sub", "a file where the workspace has a directory\n"), ("docs/target", "a file named like a skipped directory\n")):
            _put(self.stage, rel, text)
        code, out = self.promote("--dry-run")  # the name collision exists only on a case-insensitive volume
        want = {"ADDED_TARGET_ALREADY_EXISTS:docs/sub"} | ({"WORKSPACE_TARGET_NAME_COLLISION:Notes/new.md"} if os.path.exists(str(self.ws).upper()) else set())
        self.assertEqual((code, set(out["problems"])), (2, want))
        self.assertIn("docs/target", [r["path"] for r in out["added"]])
        if sys.platform != "win32": (locked := self.stage / "locked").mkdir(mode=0); unreadable, _ = self.promote("--dry-run")[1], os.chmod(locked, 0o700); self.assertIn("PermissionError", unreadable["error"])  # an unreadable directory stops the walk
        self.assertEqual(_call(promoter.main, ["--stage-dir", str(self.ws / "docs"), "--workspace-root", str(self.ws), "--dry-run"])[1]["error"], "ValueError:STAGE_AND_WORKSPACE_OVERLAP")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertRaises(SystemExit, promoter._parse_args, ["--stage-dir", str(self.stage), "--dry-run"])  # --workspace-root is required

    def test_missing_in_stage_is_reported_never_deleted(self) -> None:
        _put(self.ws, "docs/only_canonical.md", "keep\n")
        code, out = self.promote("--dry-run")
        self.assertEqual((code, out["untracked_in_stage"]), (0, ["docs/only_canonical.md"]))
        self.assertEqual(self.promote("--dry-run", "--fail-on-missing-in-stage")[1]["problems"], ["MISSING_IN_STAGE:1"])
        self.assertEqual(self.promote("--apply", phrase="x")[1]["status"], "NOTHING_TO_PROMOTE")
        self.assertTrue((self.ws / "docs/only_canonical.md").is_file())


class TestLeaseConfirmationAndRollback(_Trees):
    def _plan(self) -> dict:
        self.both("docs/a.md", "a0\n", "a1\n", 0o600)
        self.both("docs/b.md", "b0\n", "b1\n", 0o644)
        for name in ("w[1].md" if sys.platform == "win32" else "w[1]*?.md", "x.md", "y.md"):  # [, * and ? reach the ledger's fnmatch only as escaped globs
            _put(self.stage, f"fresh/one/{name}", name + "\n")
        return self.promote("--dry-run")[1]

    def test_uninitialised_symlinked_or_unleased_lease_and_targets_created_after_review_are_refused(self) -> None:
        dry = self._plan()
        for flag in ("--verify-lease", "--apply"):
            code, out = self.promote(flag, phrase=dry["confirm_phrase"] if flag == "--apply" else None)
            self.assertEqual((code, out["reason"]), (2, "ACTIVE_WRITE_LEASE_MISSING"))
            self.assertFalse(os.path.lexists(self.ws / ".nomos42_data"))
        os.makedirs((link := self.ws / promoter.LEASE_REL).parent)
        os.symlink(str(_put(self.tmp, "lease.json", "{}\n")), link)
        self.assertEqual(self.promote("--verify-lease")[1]["reason"], "ACTIVE_WRITE_LEASE_MISSING")  # a symlinked lease is not a lease
        os.unlink(link)
        self.lease("docs/a.md", "fresh/**")
        before = _snap(self.ws)
        code, out = self.promote("--verify-lease")
        self.assertEqual((code, out["reason"], out["unleased_paths"]), (2, "PATHS_NOT_LEASED", ["docs/b.md"]))
        self.assertEqual(self.promote("--apply", phrase=dry["confirm_phrase"])[0], 2)
        self.assertEqual(_snap(self.ws), before)  # zero writes
        self.lease(*dry["recommended_lease_globs"])
        self.assertEqual(self.promote("--verify-lease")[:1], (0,))
        racer = lambda plan, phrase: (_put(self.ws, "fresh/one/y.md", "racer\n"), phrase)[1]  # noqa: E731  a target appears after review
        with mock.patch.object(promoter, "read_confirmation", racer):
            self.assertEqual(self.promote("--apply", phrase=dry["confirm_phrase"])[1]["error"], "PermissionError:ADDED_TARGET_ALREADY_EXISTS:fresh/one/y.md")
        self.assertEqual([(self.ws / r).read_text() for r in ("fresh/one/y.md", "docs/a.md", "docs/b.md")], ["racer\n", "a0\n", "b0\n"])  # rolled back

    def test_confirmation_phrase_is_bound_to_the_manifest_and_test_mode(self) -> None:
        dry = self._plan()
        self.lease(*dry["recommended_lease_globs"])
        before = _snap(self.ws)
        code, out = self.promote("--apply", phrase="PROMOTE-STAGE-00000000")
        self.assertEqual((code, out["error"]), (2, "CONFIRMATION_PHRASE_MISMATCH"))
        code, out = self.promote("--apply", phrase=dry["confirm_phrase"], test_mode=False)
        self.assertEqual((code, out["error"]), (2, f"PermissionError:CONFIRM_PHRASE_FLAG_REQUIRES_{promoter.TEST_MODE_ENV}"))
        _put(self.stage, "docs/b.md", "b2\n")  # the stage moved after review: a new manifest, a new phrase
        self.assertEqual(self.promote("--apply", phrase=dry["confirm_phrase"])[1].get("error"), "CONFIRMATION_PHRASE_MISMATCH")
        self.assertEqual(_snap(self.ws), before)

    def test_mid_flight_failure_rolls_back_then_prune_and_verify(self) -> None:
        dry = self._plan()
        self.lease(*dry["recommended_lease_globs"])
        for rel in ("a/b/c", "d", "keep"):
            (self.ws / TAURI / rel).mkdir(parents=True)
        _put(self.ws, f"{TAURI}/keep/file.txt", "k\n")
        os.symlink(str(self.tmp), self.ws / TAURI / "link")
        before = _snap(self.ws)
        effects = [mock.DEFAULT] * 2 + [OSError("INJECTED_WRITE_FAILURE")] + [mock.DEFAULT] * 9  # both modified files land, the first added fails
        with mock.patch.object(promoter, "_atomic_write", wraps=promoter._atomic_write, side_effect=effects):
            code, out = self.promote("--apply", "--prune-empty-tauri-target", phrase=dry["confirm_phrase"])
        self.assertEqual((code, out["error"]), (2, "OSError:INJECTED_WRITE_FAILURE"))
        self.assertEqual(_snap(self.ws), before)  # bytes and modes restored, added files and created directories removed
        self.assertEqual((self.promote("--verify")[0], self.promote("--dry-run")[1]["empty_tauri_target_dirs_count"]), (1, 4))
        code, out = self.promote("--apply", "--prune-empty-tauri-target", phrase=dry["confirm_phrase"])
        self.assertEqual((code, out["status"], out["pruned_dirs"]), (0, "STAGE_PROMOTED", [f"{TAURI}/{r}" for r in ("a/b/c", "a/b", "a", "d")]), out)
        if sys.platform != "win32": self.assertEqual((sorted(p.name for p in (self.ws / TAURI).iterdir()), stat.S_IMODE(os.lstat(self.ws / "docs/a.md").st_mode)), (["keep", "link"], 0o600))
        self.assertEqual(self.promote("--verify")[:1], (0,))
        shutil.rmtree(self.ws / TAURI)
        (self.ws / TAURI / "e/f").mkdir(parents=True)
        self.assertEqual(promoter.prune_empty_tauri_target(self.ws), ([f"{TAURI}/e/f", f"{TAURI}/e"], []))
        self.assertTrue((self.ws / TAURI).is_dir())  # the target root itself is kept
        os.rmdir(self.ws / TAURI)
        (self.tmp / "outside/g").mkdir(parents=True)
        os.symlink(str(self.tmp / "outside"), self.ws / TAURI)
        self.assertEqual(promoter.prune_empty_tauri_target(self.ws), ([], []))  # a symlinked target root is never walked
        self.assertTrue((self.tmp / "outside/g").is_dir())

    def test_console_prompt_and_signals_held_only_from_confirmation_to_printed_outcome(self) -> None:
        self.assertTrue({"SIGINT", "SIGTERM", "SIGHUP"} <= {s.name for s in promoter.DEFERRED_SIGNALS} or sys.platform == "win32")
        dry = self._plan()
        self.lease(*dry["recommended_lease_globs"])
        console, real_open, real_write, before = mock.MagicMock(), open, promoter._atomic_write, _snap(self.ws)
        console.__enter__.return_value, console.readline.side_effect = console, KeyboardInterrupt  # Ctrl-C at the prompt
        fake_open = lambda p, *a, **k: console if p in ("/dev/tty", "CONIN$", "CONOUT$") else real_open(p, *a, **k)  # noqa: E731
        with mock.patch.object(promoter, "open", fake_open, create=True):
            self.assertEqual(self.promote("--apply")[1]["error"], "INTERRUPTED_BEFORE_WRITE")
        self.assertEqual(_snap(self.ws), before)
        self.assertNotIn(dry["confirm_phrase"], str(console.write.call_args_list))  # the operator types the reviewed phrase
        console.readline.side_effect, console.readline.return_value = None, dry["confirm_phrase"] + "\n"
        sigint = lambda p, d, m: (signal.raise_signal(signal.SIGINT), real_write(p, d, m))  # noqa: E731  Ctrl-C during each write
        with mock.patch.object(promoter, "open", fake_open, create=True), mock.patch.object(promoter, "_atomic_write", sigint):
            code, out = self.promote("--apply")
        self.assertEqual((code, out["status"]), ("KeyboardInterrupt", "STAGE_PROMOTED"))  # printed first; the held SIGINT was delivered after
        self.assertEqual(self.promote("--verify")[0], 0)  # every file was written


class TestPackageChecksumUpdater(_Trees):
    def setUp(self) -> None:
        super().setUp()
        for rel in (pkg.CASK_REL, pkg.WINGET_REL):
            _put(self.ws, rel, re.sub(rb'(?i)(sha256\s+"|InstallerSha256:\s*")[0-9a-f]{64}(")', rb'\g<1>' + ZERO.encode() + rb'\g<2>', (ROOT / rel).read_bytes(), count=1))
        self.dmg, self.msi = (_put(self.tmp, name, os.urandom(4096)) for name in ("CompliAhead_23.16.2_universal.dmg", "CompliAhead_23.16.2_x64_en-US.msi"))

    def run_pkg(self, *argv: str) -> tuple[int, dict]:
        return _call(pkg.main, ["--workspace-root", str(self.ws), *argv])

    def test_check_dry_run_apply_and_byte_identity(self) -> None:
        code, out = self.run_pkg("--check-placeholders")
        self.assertEqual((code, out["problems"]), (2, [f"ZERO_PLACEHOLDER_SHA256:{pkg.CASK_REL}", f"ZERO_PLACEHOLDER_SHA256:{pkg.WINGET_REL}"]))
        before = _snap(self.ws)
        dmg_sha, msi_sha = (hashlib.sha256(p.read_bytes()).hexdigest() for p in (self.dmg, self.msi))
        code, out = self.run_pkg("--dmg", str(self.dmg), "--win-installer", str(self.msi), "--dry-run")
        self.assertEqual((code, out["updates"][pkg.CASK_REL]["new"], out["updates"][pkg.WINGET_REL]["new"]), (0, dmg_sha, msi_sha.upper()))
        self.assertEqual(_snap(self.ws), before)
        code, out = self.run_pkg("--dmg", str(self.dmg), "--apply")
        self.assertEqual((code, out["written"], self.run_pkg("--check-placeholders")[1]["problems"]), (0, [pkg.CASK_REL], [f"ZERO_PLACEHOLDER_SHA256:{pkg.WINGET_REL}"]))
        real_write = pkg._atomic_write
        with mock.patch.object(pkg, "_atomic_write", lambda path, data: (signal.raise_signal(signal.SIGINT), real_write(path, data))):  # Ctrl-C mid-write
            code, out = self.run_pkg("--win-installer", str(self.msi), "--apply")
        self.assertEqual((code, out["written"]), ("KeyboardInterrupt", [pkg.WINGET_REL]))  # held until the outcome was printed
        self.assertEqual(self.run_pkg("--check-placeholders")[:1], (0,))
        for rel, token in ((pkg.CASK_REL, dmg_sha), (pkg.WINGET_REL, msi_sha.upper())):
            original = before[rel][1]
            self.assertEqual((original.count(ZERO.encode()), (self.ws / rel).read_bytes()), (1, original.replace(ZERO.encode(), token.encode())))  # only the token moved
            if sys.platform != "win32": self.assertEqual(stat.S_IMODE(os.lstat(self.ws / rel).st_mode), before[rel][0] & 0o7777)

    def test_refuses_symlink_missing_empty_and_unmatched_inputs(self) -> None:
        os.symlink(str(self.dmg), link := self.tmp / "link.dmg")
        for argv, needle in (((("--dmg", str(link))), "ARTIFACT_SYMLINK_REFUSED"), (("--dmg", str(self.tmp / "nope.dmg")), "ARTIFACT_MISSING"),
                             (("--dmg", str(_put(self.tmp, "empty.dmg", b""))), "ARTIFACT_EMPTY"), ((), "NO_ARTIFACT_GIVEN"), (("--dmg", str(self.tmp)), "ARTIFACT_NOT_REGULAR_FILE")):
            with self.subTest(needle):
                code, out = self.run_pkg(*argv, "--apply")
                self.assertEqual(code, 2)
                self.assertIn(needle, out["error"])
        self.assertIn("ARTIFACT_NAME_MISMATCH:CompliAhead_23.16.2_x64_en-US.msi!=CompliAhead_23.16.2_universal.dmg", self.run_pkg("--dmg", str(self.msi), "--apply")[1]["error"])
        real_read, before, reads = pkg.read_manifest, (self.ws / pkg.CASK_REL).read_bytes(), iter((False, True))
        drift = lambda ws, rel: (lambda d, m: (d + b"# edited\n" if next(reads) else d, m))(*real_read(ws, rel))  # noqa: E731
        with mock.patch.object(pkg, "read_manifest", drift):
            self.assertIn("MANIFEST_CHANGED_DURING_UPDATE", self.run_pkg("--dmg", str(self.dmg), "--apply")[1]["error"])
        self.assertEqual((self.ws / pkg.CASK_REL).read_bytes(), before)
        snap = _snap(self.ws)
        with mock.patch.object(pkg, "_atomic_write", wraps=pkg._atomic_write, side_effect=[mock.DEFAULT, OSError("INJECTED_SECOND_WRITE"), mock.DEFAULT]):
            self.assertIn("INJECTED_SECOND_WRITE", self.run_pkg("--dmg", str(self.dmg), "--win-installer", str(self.msi), "--apply")[1]["error"])
        self.assertEqual(_snap(self.ws), snap)  # the cask written first was restored: both manifests move together or not at all
        with mock.patch.object(pkg, "_atomic_write", wraps=pkg._atomic_write, side_effect=[mock.DEFAULT, OSError("INJECTED_SECOND_WRITE"), OSError("INJECTED_RESTORE")]):
            self.assertEqual(self.run_pkg("--dmg", str(self.dmg), "--win-installer", str(self.msi), "--apply")[1]["error"], f"RuntimeError:MANIFEST_RESTORE_INCOMPLETE:{pkg.CASK_REL}")
        with mock.patch.object(pkg.hashlib, "file_digest", return_value=mock.Mock(hexdigest=lambda: ZERO)):
            self.assertIn("ARTIFACT_ZERO_DIGEST", self.run_pkg("--dmg", str(self.dmg), "--apply")[1]["error"])
        cask = self.ws / pkg.CASK_REL
        os.replace(cask, moved := self.tmp / "cask.rb")
        os.symlink(str(moved), cask)
        self.assertIn("MANIFEST_UNDER_SYMLINK", self.run_pkg("--dmg", str(self.dmg), "--apply")[1]["error"])
        os.unlink(cask)
        _put(self.ws, pkg.CASK_REL, moved.read_text(encoding="utf-8") + f'  sha256 "{ZERO}"\n')
        self.assertIn("SHA256_TOKEN_COUNT_2", self.run_pkg("--check-placeholders")[1]["error"])

    def test_render_homebrew_and_winget_round_trip(self) -> None:
        self.assertEqual(self.run_pkg("--dmg", str(self.dmg), "--win-installer", str(self.msi), "--apply")[0], 0)  # then the templates must match render-homebrew/-winget
        dmg_sha, msi_sha = (hashlib.sha256(p.read_bytes()).hexdigest() for p in (self.dmg, self.msi))
        env = {k: os.environ[k] for k in ("HOME", "PATH", "USER", "LANG") if k in os.environ} | {"COMPLIAHEAD_ROOT": str(self.ws)}
        render = lambda *argv: json.loads(subprocess.run([PY, "-I", str(ROOT / "scripts/category_b_desktop_notarize.py"), *argv], capture_output=True, text=True,  # noqa: E731
                                                         env=env, cwd=str(self.ws), timeout=120, check=True).stdout)["files"]
        cask = (self.ws / pkg.CASK_REL).read_text(encoding="utf-8").replace("#{version}", "23.16.2")
        url = re.search(r'\n  url "([^"]+)"', cask).group(1)
        rendered = render("render-homebrew", "--version", "23.16.2", "--sha256", dmg_sha, "--url", url)["compliahead-studio.rb"]
        self.assertEqual(rendered.splitlines(), [ln for ln in cask.splitlines() if not ln.startswith("#")])
        inst = (self.ws / pkg.WINGET_REL).read_text(encoding="utf-8")
        files = render("render-winget", "--version", "23.16.2", "--sha256", msi_sha, "--url", re.search(r"InstallerUrl: (\S+)", inst).group(1))
        kv = lambda s: {k: v.strip('"') for k, v in re.findall(r"^\s*-?\s*([A-Za-z0-9]+): (.+)$", s, re.M)}  # noqa: E731  (render quotes values)
        self.assertEqual(kv(files["CompliAhead.Studio.installer.yaml"]), kv(inst))


class TestChecklistsAndOwnedFileHygiene(unittest.TestCase):
    def test_checklists_two_seal_sequence_and_flags(self) -> None:
        stage, win = (json.loads((ROOT / f"governance/{n}_CHECKLIST.json").read_text(encoding="utf-8")) for n in ("STAGE_PROMOTION_AND_CUTOVER", "WIN32_OWNER_CUTOVER"))
        self.assertEqual([(d["conformity"], d["inferred_anger_or_yelling"], d["seq_no_sequence"]["display"]) for d in (stage, win)],  # stage: baseline b .. b + 4
                         [("Conformity: NOT CLAIMED", False, "seq_no = " + " -> ".join(str(stage["seq_no_sequence"]["baseline_seq_no"] + i) for i in range(5))), ("Conformity: NOT CLAIMED", False, "seq_no = 45 -> 46 -> 47")])
        self.assertEqual([(s.get("owner_tty_seal"), s["seq_no_after"] - stage["seq_no_sequence"]["baseline_seq_no"]) for s in stage["steps"] if s.get("owner_tty_seal")], [(1, 1), (2, 3), (3, 4)])
        cmds = [c for s in stage["steps"] + win["steps"] for c in s["commands"]]
        self.assertFalse([c for c in cmds if "nomos checkpoint" in c or "-I scripts/promote_stage" in c])  # no such subcommand; the promoter runs from the stage
        self.assertFalse([c for s in stage["steps"] if s["step"] > 4 for c in s["commands"] if "promote_stage_to_canonical" in c])  # its --verify refuses once step 7 patches protected files
        self.assertEqual(([bool(win["steps"][i].get("skip_when")) for i in range(5)], stage["steps"][0]["commands"][0]), ([True, True, False, False, False], "cd <WORKSPACE_ROOT>"))
        for s in stage["steps"] + win["steps"]:  # each step-up approval is signed with the authority key, read only from this variable
            first = next((i for i, c in enumerate(s["commands"]) if re.search(r"nomos (lease grant|lease clear|status --seal)", c)), None)
            self.assertTrue(first is None or any(c.startswith("export NOMOS42_AUTHORITY_PRIVKEY_PATH=") for c in s["commands"][:first]), s)
            self.assertTrue("owner_tty_seal" not in s or "/opt/homebrew/bin/python3 -I ./nomos status" in s["commands"][:first], s)  # a seal records the tree as it is
        for c in cmds:  # every flag in either checklist exists in the script it names
            for script, parse in (("promote_stage_to_canonical.py ", promoter._parse_args), ("apply_win32_protected_locks.py ", applicator._parse_args)):
                if script in c:
                    parse(c.split(script, 1)[1].split())
        flat = " ".join(cmds)
        for needle in ("--verify-lease", "--apply --prune-empty-tauri-target", "-I /private/tmp/ca_v1_w6_final/stage/scripts/promote_stage_to_canonical.py --stage-dir /private/tmp/ca_v1_w6_final/stage --workspace-root <WORKSPACE_ROOT> --verify",
                       "lease grant", "--apply --verify-authority-key --enforce-canonical-modes", "status --seal WIN32_PROTECTED_LOCKS_V23"):
            self.assertIn(needle, flat)
        self.assertIn("--enforce-canonical-modes", " ".join(win["steps"][2]["commands"]))
        enforced = {rel: int(m, 8) for rel, m in win["canonical_mode_enforcement"]["modes"].items()}
        self.assertEqual((enforced, {t["path"]: int(t["canonical_mode"], 8) for t in win["protected_targets"]}), ({rel: mode for rel, _k, _f, mode in applicator.TARGETS},) * 2)

    def test_owned_files_hygiene(self) -> None:
        for rel, cap in OWNED.items():
            meta, text = os.lstat(ROOT / rel), (ROOT / rel).read_text(encoding="utf-8")
            with self.subTest(rel=rel):
                self.assertTrue(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1)
                self.assertLessEqual(len(text.splitlines()), cap)
                self.assertIsNone(re.search(re.escape(H) + r"(?!localhost[:/]|127\.0\.0\.1[:/]|\[::1\])", text))
                if rel.endswith(".py"):
                    self.assertIn("inferred_anger_or_yelling: bool = False", text)
                    self.assertIn('\nif __name__ == "__main__":\n', text)
                    top = [n for n in ast.parse(text).body if not isinstance(n, (ast.FunctionDef, ast.ClassDef, ast.If))]
                    self.assertEqual([c for s in top for c in ast.walk(s) if isinstance(c, ast.Call) and getattr(c.func, "attr", "") == "umask"], [])
                if rel.startswith("scripts/"):
                    if sys.platform != "win32": self.assertEqual(stat.S_IMODE(meta.st_mode), 0o755)
                    self.assertIn("os.umask(0o077)", text.split("def main(")[1])
                if rel.endswith(".yaml"):
                    self.assertRegex(text.splitlines()[0], r"^# yaml-language-server: \$schema=https://aka\.ms/winget-manifest\.(version|defaultLocale|installer)\.1\.6\.0\.schema\.json$")


if __name__ == "__main__":
    unittest.main()
