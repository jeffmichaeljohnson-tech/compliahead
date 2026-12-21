#!/usr/bin/env python3
"""Wave-6 Lane T1: staged v23 root plugin/marketplace/MCP manifests, protected wiring install and the 3-seal cutover checklist.
Run: `/opt/homebrew/bin/python3 -I -B -m unittest discover -s tests -t . -p "test_v1_w6_lane1_protected_wiring_and_cutover.py" -v`.
Every install runs in a temporary workspace; nothing under the repository is written. Conformity: NOT CLAIMED.
"""

from __future__ import annotations

import contextlib, io, json, os, re, shutil, sqlite3, stat, sys, tempfile, unittest  # noqa: E401
from pathlib import Path
from unittest import mock

ROOT, sys.dont_write_bytecode = Path(__file__).resolve().parents[1], True
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import bootstrap.fs_atomic_writer as faw  # noqa: E402
import scripts.apply_win32_protected_locks as w32  # noqa: E402
from engine.integrity_ledger import IMMUTABLE_PROTECTED_PREFIXES, PersistentWormLedgerFIM  # noqa: E402
from engine.ledger_verify import is_immutable_protected_path  # noqa: E402
from patches import apply_protected_wiring as wiring  # noqa: E402

inferred_anger_or_yelling: bool = False

STAGED = ROOT / "patches/staged"
MKT = ROOT / "platforms/claude_marketplace/marketplace.json"
NEW_TARGETS = (("claude_plugin_v23.json", ".claude-plugin/plugin.json", 0o600),
               ("claude_marketplace_v23.json", ".claude-plugin/marketplace.json", 0o600), ("mcp_root_v23.json", ".mcp.json", 0o600))
MCP_SERVER = {"command": "python3", "args": ["-I", "mcp/compliahead_mcp_server.py"], "env": {"PYTHONSAFEPATH": "1", "PYTHONNOUSERSITE": "1"}}
CHECKLIST = ROOT / "governance/STAGE_PROMOTION_AND_CUTOVER_CHECKLIST.json"
WIN32_CHECKLIST = ROOT / "governance/WIN32_OWNER_CUTOVER_CHECKLIST.json"
EXPORT = 'export NOMOS42_AUTHORITY_PRIVKEY_PATH="$HOME/.nomos42/keys/iso42001_authority.pem"'
OWNED = {"patches/apply_protected_wiring.py": 380, "patches/staged/claude_plugin_v23.json": 0, "patches/staged/claude_marketplace_v23.json": 0,
         "patches/staged/mcp_root_v23.json": 0, "governance/STAGE_PROMOTION_AND_CUTOVER_CHECKLIST.json": 0,
         "tests/test_v1_w5_lane1_stage_promoter_and_cutover.py": 380, "tests/test_v1_w5_lane4_mv3_and_ci_workflows.py": 380,
         "tests/test_v1_w6_lane1_protected_wiring_and_cutover.py": 380}
PLAINTEXT = "ht" + "tp://"


def _tmp(case: unittest.TestCase) -> Path:
    d = tempfile.TemporaryDirectory(prefix="w6_lane1_")
    case.addCleanup(d.cleanup)
    return Path(d.name).resolve()  # macOS: /var -> /private/var, and the win32 tool refuses targets under a symlink


def _staged_copy(case: unittest.TestCase) -> Path:
    dst = _tmp(case) / "staged"
    shutil.copytree(STAGED, dst, ignore=shutil.ignore_patterns("__pycache__"))
    return dst


def _workspace(case: unittest.TestCase) -> Path:
    """Minimal unenrolled workspace (the same seed set as test_past_work_refactor_track_a)."""
    ws = _tmp(case) / "ws"
    (ws / "engine").mkdir(parents=True)
    (ws / "governance").mkdir()
    for name in ("__init__.py", "p256_verify.py", "policy_gate.py", "stepup_review.py"):
        shutil.copy2(ROOT / "engine" / name, ws / "engine" / name)
    shutil.copy2(ROOT / "governance/CORE-VALUES-MASTER.md", ws / "governance/CORE-VALUES-MASTER.md")
    return ws


def _apply(ws: Path, umask: int = 0o077) -> dict:
    old = os.umask(umask)  # the CLI runs under 0o077; created parents must still come out 0o755
    try:
        return wiring.apply_protected_wiring(ws)
    finally:
        os.umask(old)


class TestStagedManifests(unittest.TestCase):
    def test_marketplace_is_a_byte_copy_of_the_platform_marketplace(self) -> None:
        raw = (STAGED / "claude_marketplace_v23.json").read_bytes()
        self.assertEqual(raw, MKT.read_bytes())
        plugin = json.loads(raw)["plugins"][0]
        self.assertEqual((plugin["name"], plugin["version"], plugin["source"]), ("compliahead", "23.16.2", "./"))

    def test_plugin_manifest_fields_align_with_the_marketplace(self) -> None:
        doc = json.loads((STAGED / "claude_plugin_v23.json").read_text(encoding="utf-8"))
        mkt_plugin = json.loads(MKT.read_text(encoding="utf-8"))["plugins"][0]
        self.assertEqual((doc["name"], doc["version"], doc["description"]), ("compliahead", "23.16.2", mkt_plugin["description"]))
        self.assertEqual((doc["license"], doc["homepage"], doc["keywords"]), (mkt_plugin["license"], mkt_plugin["homepage"], mkt_plugin["keywords"]))

    def test_mcp_root_is_portable_and_the_plugin_override_and_skills_path_match_the_installed_layout(self) -> None:
        self.assertEqual(json.loads((STAGED / "mcp_root_v23.json").read_text(encoding="utf-8")), {"mcpServers": {"compliahead": MCP_SERVER}})
        self.assertTrue((ROOT / MCP_SERVER["args"][1]).is_file() and not any(os.path.isabs(a) for a in MCP_SERVER["args"]))
        doc = json.loads((STAGED / "claude_plugin_v23.json").read_text(encoding="utf-8"))  # the plugin is copied to a cache dir
        self.assertEqual(doc["mcpServers"], {"compliahead": dict(MCP_SERVER, args=["-I", "${CLAUDE_PLUGIN_ROOT}/" + MCP_SERVER["args"][1]])})
        self.assertEqual(doc["skills"], "./.claude/skills")
        self.assertEqual({d: s for s, d, _ in wiring.WIRING_TARGETS}[doc["skills"][2:] + "/ai-governance-architect/SKILL.md"], "SKILL_v23.md")

    def test_no_host_paths_legacy_strings_or_plaintext_remote_urls(self) -> None:
        remote = re.compile(re.escape(PLAINTEXT) + r"(?!localhost[:/]|127\.0\.0\.1[:/])")
        for staged, _, _ in NEW_TARGETS:
            text = (STAGED / staged).read_text(encoding="utf-8")
            with self.subTest(staged=staged):
                for banned in ("/Users/", "C:\\\\Users", "nomos42", "22.0.0", "/opt/homebrew"):
                    self.assertNotIn(banned, text)
                self.assertIsNone(remote.search(text))
                self.assertTrue(text.endswith("}\n"))


class TestVerifyStagedBundle(unittest.TestCase):
    def test_wiring_targets_hold_the_three_root_manifests_and_the_repository_bundle_is_valid(self) -> None:
        self.assertEqual(wiring.WIRING_TARGETS[-3:], NEW_TARGETS)
        self.assertEqual(len({d for _, d, _ in wiring.WIRING_TARGETS}), len(wiring.WIRING_TARGETS))
        res = wiring.verify_staged_bundle()
        self.assertEqual((res["valid"], res["violations"], res["files_verified"]), (True, [], len(wiring.WIRING_TARGETS)))
        by_dest = {t["destination"]: t for t in res["targets"]}
        for staged, dest, mode in NEW_TARGETS:
            self.assertEqual((by_dest[dest]["staged"], by_dest[dest]["mode_octal"]), (staged, oct(mode)))

    def _violations(self, name: str, text: str) -> list[str]:
        s_dir = _staged_copy(self)
        (s_dir / name).write_text(text, encoding="utf-8")
        res = wiring.verify_staged_bundle(s_dir)
        self.assertFalse(res["valid"])
        return res["violations"]

    def test_malformed_json_fails_closed(self) -> None:
        for staged, _, _ in NEW_TARGETS:
            for bad in ("{", "", '{"name": "compliahead",}', "\ufeff{}", '{"a": {}, "a": {"b": 1}}', '{"a": NaN}', '{"a": -Infinity}'):
                with self.subTest(staged=staged, bad=bad):
                    self.assertIn(f"JSON_PARSE_ERROR:{staged}", self._violations(staged, bad))

    def test_host_path_leaks_fail_closed_in_raw_and_escaped_forms(self) -> None:
        escaped = '{"mcpServers": {"compliahead": {"command": "python3", "args": ["-I", "x", "\\/Users\\/x"]}}}'  # decodes to /Users/x
        self.assertEqual(self._violations("mcp_root_v23.json", escaped), ["HOST_PATH_LEAK:mcp_root_v23.json"])
        plugin = json.loads((STAGED / "claude_plugin_v23.json").read_text(encoding="utf-8"))
        leak = json.dumps(dict(plugin, homepage="file:///Users/someone/site"))
        self.assertEqual(self._violations("claude_plugin_v23.json", leak), ["HOST_PATH_LEAK:claude_plugin_v23.json"])
        for field, value in (("args", ["-I", "/Users/someone/repo/mcp/compliahead_mcp_server.py"]), ("args", ["-I", "C:\\Users\\someone\\server.py"]),
                             ("args", ["-I", "c:/users/x/server.py"]), ("command", "/opt/homebrew/bin/python3"),
                             ("args", ["-I", "~/server.py"]), ("command", "D:\\py\\python.exe")):
            text = json.dumps({"mcpServers": {"compliahead": dict(MCP_SERVER, **{field: value})}})
            with self.subTest(field=field, value=value):  # a literal absolute launch path only resolves on one host
                self.assertEqual(self._violations("mcp_root_v23.json", text), ["HOST_PATH_LEAK:mcp_root_v23.json"])
        plugin["mcpServers"]["compliahead"]["args"] = ["-I", "/srv/mcp/compliahead_mcp_server.py"]
        self.assertEqual(self._violations("claude_plugin_v23.json", json.dumps(plugin)), ["HOST_PATH_LEAK:claude_plugin_v23.json"])

    def test_wrong_shapes_fail_closed(self) -> None:
        plugin = json.loads((STAGED / "claude_plugin_v23.json").read_text(encoding="utf-8"))
        cases = (("mcp_root_v23.json", "[]"), ("mcp_root_v23.json", '{"mcpServers": {}}'),
                 ("mcp_root_v23.json", '{"mcpServers": {"a": {"command": "x", "args": [1]}}}'), ("claude_marketplace_v23.json", '{"plugins": []}'),
                 ("claude_plugin_v23.json", json.dumps(dict(plugin, skills="/abs/skills"))),
                 ("claude_plugin_v23.json", json.dumps(dict(plugin, skills=["./a/../../x"]))), ("claude_plugin_v23.json", json.dumps(dict(plugin, mcpServers={}))))
        for name, text in cases:
            with self.subTest(name=name, text=text[:60]):
                self.assertEqual(self._violations(name, text), [f"JSON_SHAPE_ERROR:{name}"])

    def test_missing_linked_or_non_utf8_staged_files_fail_closed(self) -> None:
        for kind, code in (("missing", "MISSING_STAGED_FILE"), ("symlink", "STAGED_FILE_NOT_REGULAR"), ("hardlink", "STAGED_FILE_NOT_REGULAR"), ("latin1", "NOT_UTF8")):
            s_dir = _staged_copy(self)
            src, aside = s_dir / "mcp_root_v23.json", s_dir.parent / "aside.json"
            if kind in ("missing", "symlink"):
                src.replace(aside)
            if kind == "symlink":
                os.symlink(aside, src)
            elif kind == "hardlink":
                os.link(src, aside)
            elif kind == "latin1":
                src.write_bytes(b'{"x": "\xe9"}\n')
            with self.subTest(kind=kind):
                res = wiring.verify_staged_bundle(s_dir)
                self.assertEqual((res["valid"], res["violations"]), (False, [f"{code}:mcp_root_v23.json"]))

    def test_stale_or_missing_version_fails_closed(self) -> None:
        plugin = json.loads((STAGED / "claude_plugin_v23.json").read_text(encoding="utf-8"))
        mkt = json.loads(MKT.read_text(encoding="utf-8"))
        cases = (("claude_plugin_v23.json", dict(plugin, version="22.0.0")),
                 ("claude_plugin_v23.json", {k: v for k, v in plugin.items() if k != "version"}),
                 ("claude_plugin_v23.json", dict(plugin, description="nomos42 22.0.0")), ("claude_plugin_v23.json", dict(plugin, name="Nomos42")),
                 ("claude_marketplace_v23.json", dict(mkt, plugins=[dict(mkt["plugins"][0], version="22.0.0")])),
                 ("claude_marketplace_v23.json", dict(mkt, plugins=[mkt["plugins"][0], dict(mkt["plugins"][0], version="23.0.0")])))
        for name, doc in cases:
            with self.subTest(name=name, doc=sorted(doc)):
                self.assertEqual(self._violations(name, json.dumps(doc)), [f"STALE_VERSION:{name}"])

    def test_apply_refuses_an_invalid_bundle_before_any_write(self) -> None:
        ws = _workspace(self)
        bad = {"valid": False, "violations": ["JSON_PARSE_ERROR:mcp_root_v23.json"], "files_verified": 8, "targets": []}
        with mock.patch.object(wiring, "verify_staged_bundle", return_value=bad), self.assertRaises(RuntimeError):
            _apply(ws)
        self.assertFalse(os.path.lexists(ws / ".claude-plugin") or os.path.lexists(ws / ".mcp.json") or os.path.lexists(ws / "nomos"))


class TestIsolatedApply(unittest.TestCase):
    def test_installs_root_manifests_with_modes_and_seals_cleanly(self) -> None:
        ws = _workspace(self)
        (ws / ".mcp.json").write_text('{"mcpServers": {"nomos42": {}}}\n', encoding="utf-8")
        os.chmod(ws / ".mcp.json", 0o644)
        res = _apply(ws)
        self.assertEqual(res["status"], "WIRING_APPLIED_AND_SEALED")
        self.assertEqual(res["applied_paths"], [d for _, d, _ in wiring.WIRING_TARGETS])
        for staged, dest, mode in NEW_TARGETS:
            with self.subTest(dest=dest):
                meta = os.lstat(ws / dest)
                self.assertTrue(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1)
                if sys.platform != "win32": self.assertEqual((stat.S_IMODE(meta.st_mode), (ws / dest).read_bytes()), (mode, (STAGED / staged).read_bytes()))
        for rel in (".claude-plugin", ".claude", ".claude/skills", ".agents/plugins/nomos42/skills", "scripts/hooks"):
            if sys.platform != "win32": self.assertEqual(stat.S_IMODE(os.lstat(ws / rel).st_mode), 0o755, rel)
        self.assertEqual((ws / ".claude-plugin/marketplace.json").read_bytes(), MKT.read_bytes())
        self.assertEqual(json.loads((ws / ".mcp.json").read_text(encoding="utf-8"))["mcpServers"], {"compliahead": MCP_SERVER})
        self.assertEqual((ledger := PersistentWormLedgerFIM(ws)).verify_and_self_heal(auto_restore=False), [])
        self.assertNotIn("event_type", res["anchor"])  # the event is recorded in the ledger row, not the anchor
        with contextlib.closing(sqlite3.connect(ledger.db_path)) as conn:
            row = conn.execute("SELECT seq_no, event_type FROM worm_fim_checkpoints ORDER BY seq_no DESC LIMIT 1").fetchone()
        self.assertEqual(row, (res["anchor"]["seq_no"], wiring.SEAL_EVENT))
        self.assertEqual(res["anchor"]["seq_no"] + 1, _apply(ws)["anchor"]["seq_no"])  # re-apply: same bytes, next checkpoint
        for rel in (".claude-plugin/plugin.json", ".mcp.json"):
            (ws / rel).write_text("{}\n", encoding="utf-8")
        alerts = " ".join(PersistentWormLedgerFIM(ws).verify_and_self_heal(auto_restore=False))
        self.assertTrue(".claude-plugin/plugin.json" in alerts and ".mcp.json" in alerts, alerts)  # the seal covers the manifests

    def test_win32_transforms_survive_the_wiring(self) -> None:
        ws = _workspace(self)
        _apply(ws)
        transforms = w32.load_staged_transforms()
        w32.apply_patches(ws, *w32.evaluate(ws, transforms))  # the seal 2 state
        _apply(ws)
        report = w32.evaluate(ws, transforms)[0]  # what step 12's `--verify` checks
        self.assertEqual({rel: row.get("already_applied") for rel, row in report.items()}, {rel: True for rel, *_ in w32.TARGETS}, report)

    def test_token_and_staged_bytes_are_bound_to_what_was_verified(self) -> None:
        ws = _workspace(self)
        with self.assertRaisesRegex(PermissionError, "WIRING_BUNDLE_CHANGED_SINCE_CONFIRMATION"):
            wiring.apply_protected_wiring(ws, confirmed_token="APPLY-WIRING-00000000")
        self.assertFalse(os.path.lexists(ws / "nomos") or os.path.lexists(ws / ".mcp.json"))
        check = wiring.verify_staged_bundle()
        check["targets"][-1]["sha256"] = "0" * 64  # mcp_root_v23.json "changed" between verification and its write
        with mock.patch.object(wiring, "verify_staged_bundle", return_value=check), \
                self.assertRaisesRegex(PermissionError, "WIRING_STAGED_FILE_CHANGED_AFTER_VERIFY:mcp_root_v23.json"):
            _apply(ws)
        for rel in ("nomos", ".claude-plugin", ".agents", ".mcp.json", "engine/ledger_verify.py"):  # the eight earlier writes rolled back
            self.assertFalse(os.path.lexists(ws / rel), rel)

    def test_a_failed_restore_is_named_and_keeps_the_original_error(self) -> None:
        ws, real, old = _workspace(self), faw.write_regular_file_atomic, b'{"old": true}\n'
        (ws / ".mcp.json").write_bytes(old)

        def writer(dst: Path, data: bytes, **k: object) -> None:  # installs succeed; restoring the old bytes fails
            if data == old:
                raise OSError("restore failed")
            real(dst, data, **k)
        seal = mock.patch.object(PersistentWormLedgerFIM, "create_checkpoint", side_effect=RuntimeError("seal refused"))
        with mock.patch.object(faw, "write_regular_file_atomic", writer), seal, self.assertRaisesRegex(RuntimeError, r"WIRING_ROLLBACK_INCOMPLETE:\['\.mcp\.json'\]") as cm:
            _apply(ws)
        self.assertEqual(str(cm.exception.__context__), "seal refused")
        self.assertFalse(os.path.lexists(ws / "nomos") or os.path.lexists(ws / ".claude-plugin"))  # the other restores still ran

    def test_symlinked_parent_or_destination_is_refused_before_any_write(self) -> None:
        for kind in ("parent_link", "dest_link", "parent_file"):
            ws, outside = _workspace(self), _tmp(self) / "outside"
            outside.mkdir()
            if kind == "parent_link":
                os.symlink(outside, ws / ".claude-plugin")
            elif kind == "dest_link":
                (outside / "mcp.json").write_text("{}\n", encoding="utf-8")
                os.symlink(outside / "mcp.json", ws / ".mcp.json")
            else:
                (ws / ".claude-plugin").write_text("not a directory\n", encoding="utf-8")
            with self.subTest(kind=kind):
                with self.assertRaises(PermissionError):
                    _apply(ws)
                expected = {"mcp.json": "{}\n"} if kind == "dest_link" else {}
                self.assertEqual({p.name: p.read_text(encoding="utf-8") for p in outside.iterdir()}, expected)  # nothing written through a link
                self.assertFalse(os.path.lexists(ws / "nomos") or os.path.lexists(ws / "engine/ledger_verify.py"))
                self.assertFalse(os.path.lexists(ws / ".nomos42_data/anchors/fim_anchor.json"))

    def test_failed_seal_restores_prior_bytes_and_removes_created_directories(self) -> None:
        ws = _workspace(self)
        (ws / ".mcp.json").write_bytes(b'{"old": true}\n')
        os.chmod(ws / ".mcp.json", 0o644)
        with mock.patch.object(PersistentWormLedgerFIM, "create_checkpoint", side_effect=RuntimeError("seal refused")), self.assertRaises(RuntimeError):
            _apply(ws)
        if sys.platform != "win32": self.assertEqual(((ws / ".mcp.json").read_bytes(), stat.S_IMODE(os.lstat(ws / ".mcp.json").st_mode)), (b'{"old": true}\n', 0o644))
        for rel in (".claude-plugin", ".claude", ".agents", "scripts", "nomos", "engine/ledger_verify.py", "engine/integrity_ledger.py"):
            self.assertFalse(os.path.lexists(ws / rel), rel)
        self.assertEqual(sorted(p.name for p in (ws / "engine").iterdir()), ["__init__.py", "p256_verify.py", "policy_gate.py", "stepup_review.py"])


class TestCli(unittest.TestCase):
    def _main(self, args: list[str], typed: str = "", tty: bool = True, err: Exception | None = None) -> tuple[int, Path, str, mock.Mock]:
        self.addCleanup(os.umask, os.umask(0o077))  # main sets 0o077 for the process; restore the prior umask afterwards
        ws, read, out = _workspace(self), mock.Mock(side_effect=err) if err else mock.Mock(return_value=typed), io.StringIO()
        with mock.patch.object(wiring, "ROOT", ws), mock.patch.object(sys, "stdin", mock.Mock(isatty=lambda: tty)), \
                mock.patch.object(w32, "read_owner_confirmation", read), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(out):
            code = wiring.main(args)
        return code, ws, out.getvalue(), read

    def test_every_gate_refuses_before_any_write_and_the_token_applies(self) -> None:
        for args, kw, expect in ((["--verify-onyl"], {}, "WIRING_UNKNOWN_ARGUMENTS"), (["--authority-key"], {}, "WIRING_AUTHORITY_KEY_PATH_REQUIRED"),
                                 ([], {"tty": False}, "WIRING_APPLY_REQUIRES_OWNER_TTY"), ([], {"err": OSError("no tty")}, "WIRING_APPLY_REQUIRES_OWNER_TTY:OSError"),
                                 ([], {"typed": "APPLY-WIRING-00000000"}, "WIRING_APPLY_CONFIRMATION_MISMATCH")):
            with self.subTest(args=args, kw=sorted(kw)):
                code, ws, err, _ = self._main(args, **kw)
                self.assertEqual((code, expect in err, os.path.lexists(ws / ".mcp.json") or os.path.lexists(ws / "nomos")), (2, True, False), err)
        token = wiring.confirmation_token(wiring.verify_staged_bundle())
        code, ws, _, read = self._main([], typed=token)
        self.assertEqual((code, token in read.call_args.args[0]), (0, True))  # the prompt shows the token the owner types
        self.assertEqual((ws / ".mcp.json").read_bytes(), (STAGED / "mcp_root_v23.json").read_bytes())


class TestThreeSealChecklist(unittest.TestCase):
    doc = json.loads(CHECKLIST.read_text(encoding="utf-8"))

    def test_sequence_display_and_seal_steps(self) -> None:
        seq = self.doc["seq_no_sequence"]
        b, pre = seq["baseline_seq_no"], seq["precondition"]  # b >= 47: the owner anchor on 2026-11-01; a lower baseline refuses the owner checkout
        self.assertEqual((self.doc["conformity"], self.doc["inferred_anger_or_yelling"], b >= 47), ("Conformity: NOT CLAIMED", False, True))
        self.assertEqual([(s["owner_tty_seal"], s["seal"], s["tool"], s["seq_no_after"]) for s in seq["seals"]],  # seal order B: Wave-7's seal is b + 2
                         [(1, "STAGE_PROMOTION_V23", "promote_stage_to_canonical.py", b + 1), (2, "WIN32_PROTECTED_LOCKS_V23", "apply_win32_protected_locks.py", b + 3),
                          (3, "PROTECTED_WIRING_V23", "apply_protected_wiring.py", b + 4)])
        steps, shown = self.doc["steps"], [seq[k] for k in ("display", "after_wave7_promotion_seal", "after_owner_tty_seal_3")]
        self.assertEqual(([s["step"] for s in steps], shown), (list(range(len(steps))), ["seq_no = " + " -> ".join(str(b + i) for i in range(5)), b + 2, b + 4]))
        self.assertEqual([(s["owner_tty_seal"], s["seq_no_after"]) for s in steps if s.get("owner_tty_seal")], [(1, b + 1), (2, b + 3), (3, b + 4)])
        after = [s["seq_no_after"] for s in steps]  # steps 0-3 at b, 4-5 at b + 1, step 6 only after the Wave-7 promotion seal
        self.assertEqual((after, after[:7], f"other than {b}," in pre, f"other than {b + 2}." in pre), (sorted(after), [b] * 4 + [b + 1] * 2 + [b + 2], True, True))
        win = json.loads(WIN32_CHECKLIST.read_text(encoding="utf-8"))  # the seal 2 checklist keeps its own 45 -> 46 -> 47 sequence (Wave-7 recomputes it)
        self.assertEqual((win["seq_no_sequence"]["display"], win["target_seq_no"]), ("seq_no = 45 -> 46 -> 47", 47))

    def test_seal_labels_reach_their_commands(self) -> None:
        cmds = {s.get("owner_tty_seal"): " ".join(s["commands"]) for s in self.doc["steps"] if s.get("owner_tty_seal")}
        self.assertIn("./nomos status --seal STAGE_PROMOTION_V23", cmds[1])
        self.assertIn("./nomos status --seal WIN32_PROTECTED_LOCKS_V23", cmds[2])
        self.assertNotIn("--seal", cmds[3])  # the installer seals by itself
        self.assertIn("/opt/homebrew/bin/python3 -I ./patches/apply_protected_wiring.py", cmds[3])
        self.assertNotIn("<INTEGRATOR_EVENT>", CHECKLIST.read_text(encoding="utf-8"))

    def test_seal_three_preflight_apply_and_verification(self) -> None:
        by_step = {s["step"]: s for s in self.doc["steps"]}
        self.assertEqual(by_step[10]["commands"], ["/opt/homebrew/bin/python3 -I ./patches/apply_protected_wiring.py --verify-only"])
        self.assertIn(f"files_verified {len(wiring.WIRING_TARGETS)}", by_step[10]["expect"])
        src = (ROOT / "patches/apply_protected_wiring.py").read_text(encoding="utf-8").split("def _json_violations(")[1].split("def confirmation_token(")[0]
        for code in set(re.findall(r'f"([A-Z0-9_]+):\{', src)) | {"WIRING_UNKNOWN_ARGUMENTS"}:  # every violation the bundle check emits
            self.assertIn(code, by_step[10]["expect"])
        self.assertIn("APPLY-WIRING-", by_step[11]["typed_confirmation"])
        self.assertIn("no event_type field", by_step[11]["expect"])
        stat_cmd = next(c for c in by_step[12]["commands"] if c.startswith("stat "))
        modes = {d: oct(m)[2:] for _, d, m in wiring.WIRING_TARGETS}
        self.assertEqual([modes[p] for p in stat_cmd.split("'")[2].split()], re.findall(r"\b[67]00\b", by_step[12]["expect"]))
        self.assertEqual(by_step[11]["commands"], [EXPORT, "/opt/homebrew/bin/python3 -I ./nomos status", "/opt/homebrew/bin/python3 -I ./patches/apply_protected_wiring.py"])
        self.assertIn("OWNER_V23_PROTECTED_WIRING_SEAL", by_step[11]["expect"])
        self.assertIn("/opt/homebrew/bin/python3 -I ./nomos status", by_step[12]["commands"])
        for step in (by_step[11], by_step[12]):  # the export precedes every nomos command of seal 3
            first = next(i for i, c in enumerate(step["commands"]) if "-I ./nomos " in c + " ")
            self.assertIn(EXPORT, step["commands"][:first])
        self.assertTrue(all(dest in json.dumps(by_step[11]) + json.dumps(by_step[12]) for _, dest, _ in NEW_TARGETS))
        self.assertNotIn("nomos checkpoint", json.dumps([s["commands"] for s in self.doc["steps"]]))

    def test_every_wiring_flag_in_the_checklist_exists(self) -> None:
        src = (ROOT / "patches/apply_protected_wiring.py").read_text(encoding="utf-8").split("def main(")[1]
        tails = [c.split("apply_protected_wiring.py", 1)[1] for s in self.doc["steps"] for c in s["commands"] if "apply_protected_wiring.py" in c]
        for flag in re.findall(r"--[a-z-]+", " ".join(tails)):
            self.assertIn(f'"{flag}"', src, flag)


class TestOwnedFileHygiene(unittest.TestCase):
    def test_owned_files_are_regular_single_link_and_within_caps(self) -> None:
        for rel, cap in OWNED.items():
            meta, text = os.lstat(ROOT / rel), (ROOT / rel).read_text(encoding="utf-8")
            with self.subTest(rel=rel):
                self.assertTrue(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1)
                self.assertLessEqual(len(text.splitlines()), cap or len(text.splitlines()))  # cap 0: no line cap
                if rel.endswith(".py"):
                    self.assertIn("inferred_anger_or_yelling: bool = False", text)
                    self.assertIn('\nif __name__ == "__main__":\n', text)
                else:
                    json.loads(text)
        self.assertEqual([p for p in STAGED.rglob("*") if p.is_symlink()], [])

    def test_owned_files_are_agent_writable_and_every_wiring_destination_is_protected(self) -> None:
        for rel in OWNED:  # agents may not write protected paths, so every file this lane owns must sit outside them
            self.assertFalse(is_immutable_protected_path(rel, IMMUTABLE_PROTECTED_PREFIXES), rel)
        for _, dest, _ in wiring.WIRING_TARGETS:  # which is why an owner-run installer is needed for these
            self.assertTrue(is_immutable_protected_path(dest, IMMUTABLE_PROTECTED_PREFIXES), dest)


if __name__ == "__main__":
    unittest.main()
