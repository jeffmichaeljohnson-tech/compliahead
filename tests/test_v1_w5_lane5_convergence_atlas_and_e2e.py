"""Wave-5 Lane 5: Atlas V5 convergence copy, clean-room wheel MCP `tools/call`, conditional Wave-5 oracle checks, suite locks.

1. Every Atlas page keeps one strict CSP and zero inline `<script>` / `<style>` / `style=`; the stale "not yet verified" copy survives
   only on the Owner TTY cutover to `seq_no = 47` (a human ceremony), never on a Next-Wave closure that is now in this tree.
2. `check_mcp_tool_call_output` accepts one clean `tools/call` reply and refuses each single defect; the wheel smoke passes end to end
   with zero source-repo residue, and an unknown tool, a gate-refused string, or a new, nested or rewritten source path fails it closed.
3. `_w5_scripts_ok` is vacuous only while the Wave-5 scripts are absent; against stand-ins that emit the real scripts' report keys, each
   single contract breach (identical file promoted, changed protected file accepted or refused for another reason, wrong or non-integer skip,
   a write in the temp tree or the repo, doctor claims, network or live credentials, non-JSON or non-UTF-8 output, a hang) fails closed.
4. `oracle_runner.py` 12/12 + 12/12, `verify_genesis.py` 55/55, and `REQ-55` binds this suite.
"""
from __future__ import annotations

import html.parser
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from readiness import clean_room_smoke as crs  # noqa: E402
from readiness.verifier import ReadinessOracle  # noqa: E402
from readiness.verify_genesis import ALLOWED_REQ_KEYS  # noqa: E402
from scripts.build_release_distributions import build_all_release_distributions  # noqa: E402
from standards.acceptance_oracles import v1_oracles  # noqa: E402
from standards.acceptance_oracles.oracle_runner import run_all_acceptance_oracles  # noqa: E402

inferred_anger_or_yelling: bool = False

PY = "/opt/homebrew/bin/python3" if Path("/opt/homebrew/bin/python3").is_file() else sys.executable
ATLAS = ROOT / "apps/architecture_atlas"
ATLAS_HTML, ATLAS_JS, HUB = ATLAS / "CompliAhead_Architecture_and_Roadmap_Atlas.html", ATLAS / "architecture_atlas.js", ATLAS / "index.html"
SELF = "tests/test_v1_w5_lane5_convergence_atlas_and_e2e.py"
CAPS = {"readiness/clean_room_smoke.py": 295, "standards/acceptance_oracles/v1_oracles.py": 345, "apps/architecture_atlas/architecture_atlas.js": 365,
        "apps/architecture_atlas/atlas_hub.css": 90, "tests/test_v1_wave2_lane4_readiness_and_oracles.py": 380,
        "tests/test_v1_nw_lane5_atlas_hub_cleanroom_and_oracles.py": 380, SELF: 380}
CSP_DIRECTIVES = ("default-src 'none'", "style-src 'self'", "script-src 'self'", "img-src 'self' data:", "connect-src 'none'")
STALE = "not yet verified in this tree"
CLOSURES = ("run_mcp_bridge", "12-surface", "(qx, qy)", "brand drift", "plugin MCP bridges")
WAVE5 = ("promote_stage_to_canonical.py", "category_b_readiness_doctor.py", "9-tool V1 MCP", "MV3", "tools/call", "tests/test_v1_w5_lane5_convergence_atlas_and_e2e.py")


def _single_link(path: Path) -> bool:
    return path.is_file() and not path.is_symlink() and os.lstat(path).st_nlink == 1


def _tags(path: Path) -> list[tuple[str, dict[str, str]]]:
    tags: list[tuple[str, dict[str, str]]] = []
    parser = html.parser.HTMLParser(convert_charrefs=True)
    parser.handle_starttag = lambda tag, attrs: tags.append((tag, {k.lower(): v or "" for k, v in attrs}))
    parser.feed(path.read_text(encoding="utf-8"))
    return tags


def _sentences(text: str) -> list[str]:
    return re.split(r"(?<=[.;])\s+|</?(?:p|span|strong|li)>", html.unescape(text))  # unescape first: `&gt;` holds a `;`


class TestAtlasConvergenceCopy(unittest.TestCase):
    def test_caps_modes_single_links_and_neutrality_flags(self) -> None:
        for rel, cap in CAPS.items():
            with self.subTest(rel=rel):
                self.assertTrue(_single_link(ROOT / rel))
                self.assertLessEqual(len((ROOT / rel).read_text(encoding="utf-8").splitlines()), cap)
        if sys.platform != "win32": self.assertEqual(os.stat(ROOT / "readiness/clean_room_smoke.py").st_mode & 0o777, 0o755)
        for module in (crs, v1_oracles, sys.modules[__name__]):
            self.assertIs(module.inferred_anger_or_yelling, False)

    def test_every_page_has_one_csp_without_network_or_inline_script_or_style(self) -> None:
        pages = sorted(ATLAS.glob("*.html"))
        self.assertEqual(len(pages), 5)
        for page in pages:  # Hub + Atlas (this lane) carry the full strict CSP; the sibling pages keep connect-src 'none' and script-src 'self'
            with self.subTest(page=page.name):
                tags, low = _tags(page), page.read_text(encoding="utf-8").lower()
                csp = [a["content"] for t, a in tags if t == "meta" and a.get("http-equiv", "").lower() == "content-security-policy"]
                self.assertEqual(len(csp), 1)
                directives = CSP_DIRECTIVES if page in (HUB, ATLAS_HTML) else ("script-src 'self'", "connect-src 'none'", "object-src 'none'")
                self.assertTrue(all(d in csp[0] for d in directives), csp[0])
                self.assertNotIn("'unsafe-", csp[0].lower())
                self.assertEqual([t for t, a in tags if t == "style" or (t == "script" and not a.get("src"))], [])
                self.assertFalse(any("style" in a for _, a in tags))
                self.assertNotIn("style=", low)

    def test_stale_copy_survives_only_on_the_owner_tty_cutover(self) -> None:
        texts = {p.name: p.read_text(encoding="utf-8") for p in sorted(ATLAS.iterdir()) if p.suffix in (".html", ".js", ".css")}
        for name, text in texts.items():
            with self.subTest(name=name):
                self.assertNotIn("not yet verified here", text)
                self.assertNotIn("lands at merge", text)
                for sentence in (s for s in _sentences(text) if STALE in s):
                    self.assertRegex(sentence, r"seq_no = 46 -> 47", sentence)
                    self.assertFalse([c for c in CLOSURES if c in sentence], sentence)
        self.assertEqual((texts[ATLAS_HTML.name].count(STALE), texts[ATLAS_JS.name].count(STALE), texts[HUB.name].count(STALE)), (1, 2, 0))

    def test_closures_are_verified_and_wave5_summary_is_labelled(self) -> None:
        for path in (ATLAS_HTML, ATLAS_JS):
            text = path.read_text(encoding="utf-8")
            with self.subTest(path=path.name):
                self.assertGreaterEqual(text.count("VERIFIED_PRIMARY_FACT, staged in this tree"), 2)
                for needle in ("platforms/*_plugin/scripts/run_mcp_bridge.py", "12-surface extended", "(qx, qy)", "PENDING HUMAN CREDENTIALS",
                               "UNVERIFIED_HYPOTHESIS here until the stage merge", "tests/test_v1_w5_lane1..4_*.py", *WAVE5):
                    self.assertIn(needle, text)
        hub = HUB.read_text(encoding="utf-8")
        for needle in ("Wave-5 Pre-Seal Convergence", "PENDING HUMAN CREDENTIALS", "seven Category-B stages", "VERIFIED_PRIMARY_FACT (staged)",
                       "UNVERIFIED_HYPOTHESIS here until the stage merge runs <code>tests/test_v1_w5_lane1..4_*.py</code>",
                       "Conformity: NOT CLAIMED — Cryptographic Evidence Integrity Verified; Accredited Human Lead Auditor Attestation Required"):
            self.assertIn(needle, hub)
        for text in (hub, ATLAS_HTML.read_text(encoding="utf-8"), ATLAS_JS.read_text(encoding="utf-8")):
            self.assertNotIn("Conformity: CLAIMED", text)
            self.assertNotIn("seq_no = 47 sealed", text)
        self.assertEqual([a["href"] for t, a in _tags(HUB) if t == "a" and "cta" in a.get("class", "").split()][:4],
                         [n for n in ("CompliAhead_Architecture_and_Roadmap_Atlas.html", "CompliAhead_Route_and_Architecture_Decision_Studio.html",
                                      "CompliAhead_OS_Layer_Optical_Glass_V5.html", "CompliAhead_Organizer_Home_Optical_Glass_V1.html") if _single_link(ATLAS / n)])

    def test_node_syntax_check_of_the_atlas_script(self) -> None:
        node = shutil.which("node") or next((p for p in ("/opt/homebrew/bin/node", "/usr/local/bin/node") if Path(p).is_file()), None)
        self.assertIsNotNone(node, "node is required: a skipped syntax check would be a vacuous pass")
        proc = subprocess.run([node, "--check", str(ATLAS_JS)], capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)


def _call_replies(result: object, *extra: dict) -> str:
    rows = [{"jsonrpc": "2.0", "id": 1, "result": {"serverInfo": {"name": "CompliAhead"}}}, {"jsonrpc": "2.0", "id": 3, "result": result}, *extra]
    return "".join(json.dumps(r) + "\n" for r in rows)


def _ok_result(payload: object) -> dict:
    return {"content": [{"type": "text", "text": json.dumps(payload)}], "isError": False}


class TestToolCallCheckFailsClosed(unittest.TestCase):
    def test_request_is_a_scan_of_a_clean_string_and_positive_reply_passes(self) -> None:
        call = json.loads(crs.MCP_CALL_REQUESTS.splitlines()[-1])
        self.assertEqual((call["id"], call["method"], call["params"]["name"]), (3, "tools/call", crs.MCP_CALL_TOOL))
        self.assertIn(crs.MCP_CALL_TOOL, crs.source_mcp_tool_names(ROOT))
        self.assertEqual(call["params"]["arguments"], {"content_text": crs.MCP_CALL_TEXT})
        self.assertEqual(crs.check_mcp_tool_call_output(0, _call_replies(_ok_result({"allowed": True}))), [])
        self.assertEqual(crs.check_mcp_tool_call_output(0, _call_replies({**_ok_result({"allowed": True}), "isError": None})), [])

    def test_each_defect_is_refused(self) -> None:
        good = _call_replies(_ok_result({"allowed": True}))
        cases = {
            "returncode": (1, good), "is_error": (0, _call_replies({**_ok_result({"allowed": True}), "isError": True})),
            "not_allowed": (0, _call_replies(_ok_result({"allowed": False}))), "allowed_string": (0, _call_replies(_ok_result({"allowed": "true"}))),
            "payload_list": (0, _call_replies(_ok_result([True]))), "payload_not_json": (0, _call_replies({"content": [{"type": "text", "text": "x"}]})),
            "no_content": (0, _call_replies({"isError": False})), "empty_content": (0, _call_replies({"content": [], "isError": False})),
            "rpc_error": (0, good.replace('"id": 3, "result"', '"id": 3, "error": {"code": -32000}, "result"')),
            "missing_call": (0, good.splitlines()[0] + "\n"), "missing_initialize": (0, good.splitlines()[1] + "\n"),
            "extra_reply": (0, _call_replies(_ok_result({"allowed": True}), {"jsonrpc": "2.0", "id": 4, "result": {}})),
            "non_json": (0, good + "not json\n"), "no_output": (0, ""), "non_object": (0, "[1]\n"),
        }
        for label, (rc, stdout) in cases.items():
            with self.subTest(case=label):
                self.assertNotEqual(crs.check_mcp_tool_call_output(rc, stdout), [])


class TestCleanRoomToolCallEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="w5l5_cleanroom_")
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.base = Path(cls._tmp.name).resolve()
        cls.listing, cls.had_data = sorted(os.listdir(ROOT)), (ROOT / ".nomos42_data").exists()
        cls.smoke = crs.run_clean_room_smoke_test(ROOT)
        cls.listing_after = sorted(os.listdir(ROOT))
        cls.wheel = Path(build_all_release_distributions(ROOT, output_dir=cls.base / "dist")["wheel"]["wheel_path"])

    def _install(self, label: str) -> tuple[Path, Path, dict[str, str]]:
        pkgs, ext = self.base / f"pkgs_{label}", self.base / f"ext_{label}"
        for d in (pkgs, ext):
            d.mkdir()
        crs.extract_wheel_safely(self.wheel, pkgs)
        env = {"PATH": crs.SAFE_ENV_PATH, "HOME": str(self.base), "TMPDIR": str(self.base), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
               "PYTHONSAFEPATH": "1", "PYTHONNOUSERSITE": "1", "CLEAN_SITE_PACKAGES": str(pkgs), "FORBIDDEN_SOURCE_REPO": str(ROOT)}
        return pkgs, ext, env

    def test_smoke_passes_with_tool_call_and_zero_source_residue(self) -> None:
        smoke = self.smoke
        self.assertTrue(smoke["clean_room_verified"], smoke)
        self.assertEqual((smoke["mcp_tool_call_ok"], smoke["v1_cli_smoke_ok"], smoke["wheel_install"]["source_residue"], smoke["wheel_install"]["errors"]),
                         (True, True, [], []))
        self.assertEqual(smoke["external_dogfood"]["readiness_score_pct"], 100.0)
        self.assertGreaterEqual(smoke["mcp_stdio_tools_count"], 6)  # 6 in this lane's tree, 9 once Wave-5 lane 3 merges
        self.assertEqual(smoke["mcp_stdio_tools_count"], len(crs.source_mcp_tool_names(ROOT)))
        self.assertEqual((self.listing_after, (ROOT / ".nomos42_data").exists()), (self.listing, self.had_data))

    def test_cli_clean_room_verify_exits_zero(self) -> None:
        proc = subprocess.run([PY, "-I", str(ROOT / "compliahead"), "clean-room-verify"], cwd=ROOT, capture_output=True, text=True, timeout=600, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
        self.assertIs(json.loads(proc.stdout)["mcp_tool_call_ok"], True)

    def test_unknown_tool_and_gate_refused_string_fail_closed(self) -> None:
        pkgs, ext, env = self._install("defects")
        verify = lambda src: crs.verify_clean_room_wheel_install(pkgs, ext, env, crs.resolve_portable_python(), src)  # noqa: E731
        self.assertTrue(verify(ROOT)["mcp_tool_call_ok"])  # control on the same unpacked tree
        unknown = crs.MCP_CALL_REQUESTS.replace(crs.MCP_CALL_TOOL, "compliahead_no_such_tool")
        self.assertNotEqual(unknown, crs.MCP_CALL_REQUESTS)
        with mock.patch.object(crs, "MCP_CALL_REQUESTS", unknown):
            rep = verify(ROOT)
        self.assertEqual((rep["wheel_install_verified"], rep["mcp_tool_call_ok"], rep["v1_cli_smoke_ok"]), (False, False, True))
        self.assertTrue(any(e.startswith("MCP_CALL_REPLY_INVALID:") for e in rep["errors"]), rep["errors"])
        refused = crs.MCP_CALL_REQUESTS.replace(crs.MCP_CALL_TEXT, "rm " + "-rf /")  # the real wheel server's gate refuses it: allowed is False
        with mock.patch.object(crs, "MCP_CALL_REQUESTS", refused):
            rep = verify(ROOT)
        self.assertEqual((rep["wheel_install_verified"], rep["mcp_tool_call_ok"], [e.split(":")[0] for e in rep["errors"]]),
                         (False, False, ["MCP_CALL_FAILED"]), rep["errors"])

    def test_residue_anywhere_under_the_source_fails_closed(self) -> None:
        pkgs, ext, env = self._install("residue")
        source, real_run, names = self.base / "fake_source", crs._run_bounded, crs.source_mcp_tool_names(ROOT)
        for d in ("nested", "empty"):
            (source / d).mkdir(parents=True)
        for rel in ("keep.txt", "mode.txt"):
            (source / rel).write_text("k\n", encoding="utf-8")
        os.chmod(source / "mode.txt", 0o400)
        baseline = crs.source_tree_state(source)
        (source / "keep.txt").write_text("rewritten\n", encoding="utf-8")  # before the MCP window: only the run-wide baseline sees it

        def run_and_litter(argv, timeout, **kwargs):  # noqa: ANN001,ANN202
            if "tools/call" in kwargs.get("input", ""):
                for rel in ("stray.txt", "nested/stray.txt"):  # a top-level listing alone would miss the nested one
                    (source / rel).write_text("x\n", encoding="utf-8")
                os.chmod(source / "mode.txt", 0o644)  # same bytes, size and mtime: only the mode differs
                (source / "empty").rmdir()
                (source / "empty").write_bytes(b"")  # a directory retyped as an empty file
            return real_run(argv, timeout, **kwargs)

        with mock.patch.object(crs, "_run_bounded", run_and_litter), mock.patch.object(crs, "source_mcp_tool_names", lambda ws: names):
            rep = crs.verify_clean_room_wheel_install(pkgs, ext, env, crs.resolve_portable_python(), source, baseline)
        residue = ["empty", "keep.txt", "mode.txt", "nested/stray.txt", "stray.txt"]
        self.assertEqual((rep["wheel_install_verified"], rep["mcp_tool_call_ok"], rep["source_residue"]), (False, True, residue))  # the call itself was fine
        self.assertEqual(rep["errors"], [f"SOURCE_REPO_RESIDUE:{residue}"])
        with mock.patch.object(crs, "source_mcp_tool_names", lambda ws: names):  # control: the same fake source, left alone, passes
            self.assertEqual(crs.verify_clean_room_wheel_install(pkgs, ext, env, crs.resolve_portable_python(), source)["errors"], [])


PROMOTER_STAND_IN = '''import hashlib, json, sys
from pathlib import Path
a = sys.argv
stage, canon = Path(a[a.index("--stage-dir") + 1]), Path(a[a.index("--workspace-root") + 1])
files = lambda t: {p.relative_to(t).as_posix(): p for p in t.rglob("*") if p.is_file()}
s, c = files(stage), files(canon)
h = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
modified = sorted(r for r in s if r in c and h(s[r]) != h(c[r]))
skipped_paths = sorted(r for r in s if r in c and h(s[r]) == h(c[r]) and s[r].stat().st_mode & 0o777 != c[r].stat().st_mode & 0o777)
skipped, refused = len(skipped_paths), [r for r in modified if r.startswith("engine/")]
#MUTATION
problems = [f"PROTECTED_PATH_REFUSED:{r}" for r in refused]
print(json.dumps({"ok": not refused, "problems": problems, "added_count": len([r for r in s if r not in c]), "modified_count": len(modified),
                  "mode_only_unchanged_skipped_count": skipped, "mode_only_unchanged_skipped": skipped_paths}))
sys.exit(2 if refused else 0)
'''  # mirrors the report keys of Wave-5 lane 1's real promoter, as observed in its dry run
DOCTOR_STAND_IN = '''import json, sys
from pathlib import Path
#MUTATION
print(json.dumps({"conformity": "NOT CLAIMED", "network_used": False, "live_credentials_verified": False, "production_ready": False}))
'''


class TestWave5ScriptChecksFailClosed(unittest.TestCase):
    def _root(self, promoter: str | None = None, doctor: str | None = None) -> Path:
        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="w5l5_scripts_")))
        (root / "scripts").mkdir()
        for name, body in ((v1_oracles._W5_PROMOTER, promoter), (v1_oracles._W5_DOCTOR, doctor)):
            if body is not None:
                (root / name).write_text(body, encoding="utf-8")
        return root

    def test_absent_scripts_are_skipped_and_this_tree_matches_its_scripts(self) -> None:
        self.assertEqual(v1_oracles._w5_scripts_ok(self._root()), (True, True))
        present = tuple((ROOT / p).is_file() for p in (v1_oracles._W5_PROMOTER, v1_oracles._W5_DOCTOR))
        self.assertEqual(v1_oracles._w5_scripts_ok(ROOT), (True, True), present)  # full enforcement once the merge brings them

    def test_conforming_stand_ins_pass(self) -> None:
        root = self._root(PROMOTER_STAND_IN, DOCTOR_STAND_IN)
        self.assertEqual(v1_oracles._w5_scripts_ok(root), (True, True))
        self.assertFalse((root / ".nomos42_data").exists())

    def test_each_contract_breach_fails_closed(self) -> None:
        promoter_cases = {
            "identical_promoted": ("modified = sorted(s)", (False, True)),
            "skip_not_counted": ("skipped = 0", (False, True)),
            "dry_run_writes": ("(canon / 'engine/policy_gate.py').chmod(0o644)", (False, False)),  # the refusal half re-checks canonical modes
            "changed_protected_accepted": ("refused = []", (True, False)),
            "refused_for_another_reason": ("refused = ['ValueError:boom'] if modified else []", (True, False)),  # rc 2 alone is not a refusal
            "crashes": ("raise SystemExit(1)", (False, False)),
            "dry_run_makes_empty_dir": ("(canon / 'backup').mkdir(exist_ok=True)", (False, True)),
            "skip_count_string": ("skipped = str(skipped)", (False, True)), "skip_count_float": ("skipped = skipped + 0.5", (False, True)),
            "wrong_path_skipped": ("skipped_paths = ['README.md']", (False, True)),
            "writes_into_the_repo": ("(Path(a[0]).resolve().parents[1] / 'promoter_note.txt').write_text('x')", (False, True)),
        }
        for label, (line, expected) in promoter_cases.items():
            with self.subTest(case=label):
                self.assertEqual(v1_oracles._w5_scripts_ok(self._root(PROMOTER_STAND_IN.replace("#MUTATION", line))), expected)
        doctor_cases = {
            "claims_conformity": 'print(json.dumps({"conformity": "CLAIMED"})); sys.exit(0)',
            "creates_nomos42_data": '(Path(__file__).resolve().parents[1] / ".nomos42_data").mkdir()',
            "writes_nested_report": '(Path(__file__).resolve().parent / "doctor_report.json").write_text("{}")',  # inside scripts/: top level unchanged
            "structural_failure": 'print(json.dumps({"conformity": "NOT CLAIMED"})); sys.exit(2)',
            "non_json": 'print("ok"); sys.exit(0)',
            "non_utf8_output": 'sys.stdout.buffer.write(b"\\xff\\n"); sys.exit(0)',
            "went_online": 'print(json.dumps({"conformity": "NOT CLAIMED", "network_used": True, "live_credentials_verified": False})); sys.exit(0)',
            "claims_live_credentials": 'print(json.dumps({"conformity": "NOT CLAIMED", "network_used": False, "live_credentials_verified": True})); sys.exit(0)',
        }
        for label, line in doctor_cases.items():
            with self.subTest(case=label):
                self.assertEqual(v1_oracles._w5_scripts_ok(self._root(PROMOTER_STAND_IN, DOCTOR_STAND_IN.replace("#MUTATION", line))), (False, True))

    def test_hung_or_unlaunchable_scripts_fail_closed(self) -> None:
        root = self._root(PROMOTER_STAND_IN, DOCTOR_STAND_IN)
        for exc in (subprocess.TimeoutExpired(["promoter"], 180), FileNotFoundError("python")):
            with self.subTest(exc=type(exc).__name__), mock.patch.object(v1_oracles.subprocess, "run", side_effect=exc):
                self.assertEqual(v1_oracles._run_json(["x"], str(root)), (-1, None))
                self.assertEqual(v1_oracles._w5_scripts_ok(root), (False, False))

    def test_oracle_12_binds_both_halves(self) -> None:
        fn = v1_oracles.oracle_12_signed_updater_and_docket_normalizer
        self.assertEqual(fn()[:2], (True, True))
        for stand_in, expected in (((True, False), (True, False)), ((False, True), (False, True))):
            with self.subTest(stand_in=stand_in), mock.patch.object(v1_oracles, "_w5_scripts_ok", lambda root, r=stand_in: r):
                self.assertEqual(fn()[:2], expected)


class TestOraclesGenesisAndLock(unittest.TestCase):
    def test_oracle_runner_cli_twelve_of_twelve(self) -> None:
        proc = subprocess.run([PY, "-I", str(ROOT / "standards/acceptance_oracles/oracle_runner.py")], cwd=ROOT, capture_output=True, text=True, timeout=600, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        rep = json.loads(proc.stdout)
        self.assertEqual((rep["all_passed"], rep["oracles_executed"], rep["positive_assertions"], rep["negative_falsifications"]), (True, 12, 12, 12))
        ora = run_all_acceptance_oracles(ROOT)
        self.assertEqual((ora["all_passed"], ora["oracles_executed"]), (True, 12), [r for r in ora["results"] if not r["passed"]])

    def test_verify_genesis_cli_and_readiness_55_of_55(self) -> None:
        proc = subprocess.run([PY, "-I", str(ROOT / "readiness/verify_genesis.py")], cwd=ROOT, capture_output=True, text=True, timeout=300, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        rep = json.loads(proc.stdout)
        self.assertEqual((rep["genesis_complete"], rep["atomic_requirements_count"], rep["errors"]), (True, 55, []))
        ready = ReadinessOracle(ROOT).verify_all(run_tests=False)
        self.assertEqual((ready["total_count"], ready["verified_count"], ready["all_verified"]), (55, 55, True), ready["directory_sweep"])

    def test_req55_binds_this_suite_and_the_lock_is_canonical(self) -> None:
        raw = (ROOT / "governance/REQUIREMENTS_LOCK.json").read_text(encoding="utf-8")
        self.assertEqual(raw, json.dumps(json.loads(raw), indent=2, sort_keys=True) + "\n")
        reqs = {r["req_id"]: r for r in json.loads(raw)["requirements"]}
        self.assertTrue(all(set(r) <= set(ALLOWED_REQ_KEYS) for r in reqs.values()))
        self.assertNotIn("verification_tests", raw)
        self.assertEqual(reqs["REQ-55"]["required_files"].count(SELF), 1)
        self.assertEqual([rid for rid, r in reqs.items() if SELF in r["required_files"]], ["REQ-55"])

    def test_lane4_allowlist_names_this_suite_at_lane_five(self) -> None:
        from tests import test_v1_wave2_lane4_readiness_and_oracles as lane4  # noqa: PLC0415

        self.assertEqual(len(lane4.W5_SUITES), 5)
        self.assertEqual([n.split("_")[3] for n in lane4.W5_SUITES], [f"lane{i}" for i in range(1, 6)])
        self.assertEqual(f"tests/{lane4.W5_SUITES[4]}", SELF)


if __name__ == "__main__":
    unittest.main()
