"""Wave-6 Lane 5: conditional Wave-6 oracle checks, `0o755` clean-room wheel extraction and probes, `REQ-55` binding, Atlas Wave-6 copy.

1. `_w6_checks_ok` is vacuous while its subjects are absent; against stand-ins built from the lane 1, 2 and 4 contracts each half passes and
   each single breach (bad manifest, tampered ZIP or un-enabled `--tsa-url` accepted, `/bin/sh` allowed or run, a repo write) fails closed.
2. `extract_wheel_safely` gives `0o755` to executable regular members, strips setuid/setgid/sticky bits and refuses unsafe members first.
3. `REQ-55` binds this lane's files in a canonical lock; `W6_SUITES` is admitted; 12/12 oracles; the Atlas records Wave-6 under one CSP.
"""
from __future__ import annotations

import ast, html.parser, json, os, re, stat, subprocess, sys, tempfile, unittest, zipfile  # noqa: E401  (one line keeps the 380-LOC cap)
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from readiness import clean_room_smoke as crs, clean_room_v1_probes as probes  # noqa: E402
from standards.acceptance_oracles import v1_oracles, v1_wave6_oracles as w6  # noqa: E402
from standards.acceptance_oracles.oracle_runner import run_all_acceptance_oracles  # noqa: E402

inferred_anger_or_yelling: bool = False

SELF = "tests/test_v1_w6_lane5_cleanroom_oracles_and_atlas.py"
NEW_FILES = ("standards/acceptance_oracles/v1_wave6_oracles.py", "readiness/clean_room_v1_probes.py", SELF)
CAPS = {"standards/acceptance_oracles/v1_wave6_oracles.py": 260, "standards/acceptance_oracles/v1_oracles.py": 345, "readiness/clean_room_v1_probes.py": 240,
        "readiness/clean_room_smoke.py": 295, "apps/architecture_atlas/architecture_atlas.js": 365, "tests/test_v1_wave2_lane4_readiness_and_oracles.py": 380,
        "tests/test_v1_nw_lane5_atlas_hub_cleanroom_and_oracles.py": 380, SELF: 380}
W6_SUITES = ("test_v1_w6_lane1_protected_wiring_and_cutover.py", "test_v1_w6_lane2_binder_cli_and_wheel_doctor.py", "test_v1_w6_lane3_mcp_rest_studio_binder_zip.py",
             "test_v1_w6_lane4_autopilot_guard_and_signing_exec.py", "test_v1_w6_lane5_cleanroom_oracles_and_atlas.py")
ATLAS_HTML, ATLAS_JS = ROOT / "apps/architecture_atlas/CompliAhead_Architecture_and_Roadmap_Atlas.html", ROOT / "apps/architecture_atlas/architecture_atlas.js"
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; "
       "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
PLUGIN = {"name": "compliahead", "version": "23.17.1", "description": "CompliAhead governance plugin. Conformity: NOT CLAIMED.", "author": {"name": "CompliAhead"}}
MCP_ROOT = {"mcpServers": {"compliahead": {"command": "python3", "args": ["-I", "mcp/compliahead_mcp_server.py"], "env": {"PYTHONSAFEPATH": "1"}}}}
MARKET = {"name": "compliahead-marketplace", "plugins": [{"name": "compliahead", "version": "23.17.1", "source": "./"}]}  # lane 1's marketplace shape
BINDER_CLI = '''import json, os, sys
from pathlib import Path
sys.path.insert(0, __REPO__)
from apps.autopilot import binder_templates
from apps.autopilot.binder_organizer import AutopilotOrganizer
from apps.autopilot.binder_verifier import verify_binder_zip
from arena.jcs_and_tsa import build_synthetic_timestamp_response_der
a, ws = sys.argv[1:], Path(os.environ["COMPLIAHEAD_ROOT"])
emit = lambda doc, rc: (print(json.dumps(doc)), sys.exit(rc))
if a[0] == "export-binder":
    out = Path(a[a.index("--output") + 1])
    if "--tsa-url" in a and "--enable-network" not in a:  #NET
        emit({"ok": False, "refusal": "TSA_URL_REQUIRES_ENABLE_NETWORK"}, 2)
    org = AutopilotOrganizer(ws)
    tsa = build_synthetic_timestamp_response_der if "--synthetic-tsa" in a else None
    out.write_bytes(binder_templates.package_auditor_zip(org.binder_dir, org.fixes_dir, org.build_full_audit_binder(), tsa_token_der=tsa))
    emit({"ok": True, "conformity": "NOT CLAIMED", "rehearsal_synthetic_tsa": tsa is not None}, 0)
res = verify_binder_zip(Path(a[1]).read_bytes(), ws)
#VERIFY
emit({**res, "ok": bool(res.get("integrity_ok"))}, 0 if res.get("integrity_ok") else 2)
'''.replace("__REPO__", repr(str(ROOT)))  # follows lane 2's export-binder contract and the real verify-binder JSON shape
SIGNER = '''import hashlib, json, sys
from pathlib import Path
ALLOW = {"/usr/bin/codesign", "/usr/bin/xcrun", "/usr/bin/productsign", "/opt/homebrew/bin/python3"}
#MUTATION
raw = Path(sys.argv[sys.argv.index("--plan-json") + 1]).read_bytes()
sha, steps = hashlib.sha256(raw).hexdigest(), json.loads(raw)["steps"]
bad = [s["argv"][0] for s in steps if s["argv"][0] not in ALLOW]
if bad:
    print(json.dumps({"ok": False, "problems": [f"BINARY_NOT_ALLOWLISTED:{b}" for b in bad]})); sys.exit(2)
print(json.dumps({"conformity": "NOT CLAIMED", "mode": "DRY_RUN", "ok": True, "plan_sha256": sha, "confirmation_token": f"EXEC-SIGN-{sha[:8].upper()}",
                  "steps_validated": len(steps)}))
'''  # follows lane 4's dry-run contract


def _single_link(path: Path) -> bool:
    return path.is_file() and not path.is_symlink() and os.lstat(path).st_nlink == 1


class _Roots(unittest.TestCase):
    def _root(self, files: dict[str, str | bytes]) -> Path:
        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="w6l5_root_")))
        for rel, body in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_bytes(body if isinstance(body, bytes) else body.encode("utf-8"))
        return root

    def _staged(self, plugin: object = PLUGIN, mcp: object = MCP_ROOT) -> dict[str, str]:
        return {rel: json.dumps(doc, indent=2) + "\n" for rel, doc in ((w6._W6_PLUGIN, plugin), (w6._W6_MCP_ROOT, mcp), (w6._W6_MARKETPLACE, MARKET))}


class TestStagedManifestChecks(_Roots):
    def test_absent_subjects_are_vacuous_and_this_tree_passes(self) -> None:
        self.assertEqual(w6._w6_checks_ok(self._root({})), (True, True))
        self.assertEqual(w6._w6_checks_ok(ROOT), (True, True))

    def test_conforming_manifests_pass_both_halves(self) -> None:
        self.assertEqual(w6._staged_ok(self._root(self._staged())), (True, True))
        self.assertEqual(w6._staged_ok(self._root({w6._W6_MCP_ROOT: self._staged()[w6._W6_MCP_ROOT]})), (True, True))  # one file alone

    def test_each_manifest_defect_is_named(self) -> None:
        mcp, plugin = (lambda servers: json.dumps({"mcpServers": servers}).encode()), (lambda **kw: json.dumps({**PLUGIN, **kw}).encode())  # noqa: E731
        cases = [(w6._W6_PLUGIN, "JSON_PARSE_ERROR", raw) for raw in (b'{"name": "compliahead",', b"[1]", b"\xff{}")]
        cases += [(w6._W6_PLUGIN, "HOST_PATH_LEAK", plugin(skills=p)) for p in ("/Users/owner/ISO-42001/skills", "C:\\Users\\owner\\skills",
                                                                                "/private/tmp/ca_v1_w6_lane1/worktree/skills", "/opt/homebrew/share/skills")]
        cases += [(w6._W6_PLUGIN, "STALE_VERSION", plugin(**kw)) for kw in ({"version": "22.0.0"}, {"name": "nomos42"})]
        cases += [(w6._W6_MCP_ROOT, "MCP_SERVER_NOT_PORTABLE", mcp(s)) for s in ({"c": {"command": "/opt/homebrew/bin/python3"}}, {}, {"c": {"command": "python3", "args": "-I"}},
                                                                              {"c": {"command": "python3", "args": ["-I", "/srv/mcp.py"]}}, {"c": {"command": "~/bin/py"}})]
        cases.append((w6._W6_MCP_ROOT, "HOST_PATH_LEAK", mcp({"c": {"command": "python3", "args": ["/home/owner/mcp.py"]}})))
        cases += [(w6._W6_MARKETPLACE, "STALE_VERSION", json.dumps(d).encode()) for d in ({"plugins": [{"version": "22.0.0"}]}, {"plugins": []}, {**MARKET, "name": "nomos42"})]
        for rel, code, raw in cases:
            with self.subTest(code=code, raw=raw[:70]):
                self.assertIn(f"{code}:{rel}", w6.staged_manifest_errors(rel, raw))
        self.assertEqual([w6.staged_manifest_errors(r, b.encode()) for r, b in self._staged().items()], [[], [], []])

    def test_bad_tree_files_fail_the_positive_half(self) -> None:
        for label, files in (("malformed", {**self._staged(), w6._W6_PLUGIN: "{"}),
                             ("host_path", self._staged(mcp={"mcpServers": {"c": {"command": "python3", "args": ["/Users/o/mcp.py"]}}}))):
            with self.subTest(case=label):
                self.assertFalse(w6._staged_ok(self._root(files))[0])
        root = self._root({"outside.json": self._staged()[w6._W6_PLUGIN], "patches/staged/README.md": "x\n"})
        os.symlink(root / "outside.json", root / w6._W6_PLUGIN)
        self.assertFalse(w6._staged_ok(root)[0])

    def test_negative_half_is_load_bearing(self) -> None:
        with mock.patch.object(w6, "staged_manifest_errors", lambda name, raw: []):
            self.assertEqual(w6._staged_ok(self._root(self._staged())), (True, False))


class TestBinderAndSigningChecks(_Roots):
    def _binder(self, verify: str = "#VERIFY", net: str = ":  #NET") -> Path:
        return self._root({"compliahead": BINDER_CLI.replace("#VERIFY", verify).replace(":  #NET", net), w6._W6_BINDER: "# export-binder present\n"})

    def test_binder_stand_in_passes_and_each_breach_fails_closed(self) -> None:
        self.assertEqual(w6._binder_ok(self._binder()), (True, True))
        cases = {
            "tampered_zip_accepted": (self._binder(verify='res = {**res, "integrity_ok": True}'), (True, False)),
            "network_without_flag_accepted": (self._binder(net=" and False:"), (True, False)),
            "synthetic_tsa_not_reported": (self._root({"compliahead": BINDER_CLI.replace('"rehearsal_synthetic_tsa": tsa is not None', '"rehearsal_synthetic_tsa": False'),
                                                       w6._W6_BINDER: "#\n"}), (False, True)),
            "export_crashes": (self._root({"compliahead": "raise SystemExit(1)\n", w6._W6_BINDER: "#\n"}), (False, False)),
        }
        for label, (root, expected) in cases.items():
            with self.subTest(case=label):
                self.assertEqual(w6._binder_ok(root), expected)

    def _signer(self, line: str = "#MUTATION", extra: dict | None = None) -> Path:
        return self._root({w6._W6_SIGNER: SIGNER.replace("#MUTATION", line), **(extra or {})})

    def test_signing_stand_in_passes_and_each_breach_fails_closed(self) -> None:
        self.assertEqual(w6._signing_ok(self._signer()), (True, True))
        run_shell = ('import subprocess; [subprocess.run(s["argv"], check=False) for s in json.loads(Path(sys.argv[sys.argv.index("--plan-json") + 1])'
                     '.read_bytes())["steps"] if s["argv"][0] == "/bin/sh"]')
        chain_only = ('ALLOW.add("/bin/sh"); _p = Path(sys.argv[sys.argv.index("--plan-json") + 1]).read_text(); '
                      '_ = (print(json.dumps({"ok": False})), sys.exit(2)) if any(t in _p for t in ";&|<>") else None')
        cases = {
            "shell_allowlisted": ('ALLOW.add("/bin/sh")', (True, False)), "shell_run_in_dry_run": (run_shell, (True, False)),
            "shell_allowed_only_chain_tokens_refused": (chain_only, (True, False)),  # the allowlist itself must refuse /bin/sh
            "token_not_bound_to_plan": ("hashlib.sha256 = hashlib.md5", (False, True)),
            "dry_run_writes_report": ('Path(sys.argv[sys.argv.index("--plan-json") + 1]).with_name("report.txt").write_text("x")', (False, False)),
            "crashes": ("raise SystemExit(3)", (False, False)),  # a refusal must be explicit JSON, not any non-zero exit
        }
        for label, (line, expected) in cases.items():
            with self.subTest(case=label):
                self.assertEqual(w6._signing_ok(self._signer(line)), expected)

    def test_repo_write_fails_the_combined_positive_half(self) -> None:
        root = self._signer('Path(__file__).with_name("note.txt").write_text(str(len(sys.argv)))')
        self.assertEqual(w6._signing_ok(root), (True, True))  # the temp trees stay clean
        self.assertEqual(w6._w6_checks_ok(root), (False, True))  # but the repo changed

    def test_hung_or_unlaunchable_subjects_fail_closed(self) -> None:
        root = self._signer()
        for exc in (subprocess.TimeoutExpired(["signer"], 180), FileNotFoundError("python")):
            with self.subTest(exc=type(exc).__name__), mock.patch.object(w6.subprocess, "run", side_effect=exc):
                self.assertEqual(w6._run_json(["x"], str(root)), (-1, None))
                self.assertEqual(w6._signing_ok(root), (False, False))

    def test_oracle_12_binds_both_wave6_halves(self) -> None:
        fn = v1_oracles.oracle_12_signed_updater_and_docket_normalizer
        self.assertEqual(fn()[:2], (True, True))
        for stand_in in ((True, False), (False, True)):
            with self.subTest(stand_in=stand_in), mock.patch.object(v1_oracles, "_w6_checks_ok", lambda root, r=stand_in: r):
                self.assertEqual(fn()[:2], stand_in)
        self.assertIs(v1_oracles._w5_scripts_ok, w6._w5_scripts_ok)  # moved, still re-exported for the Wave-5 suite


def _wheel(path: Path, members: dict[str, int]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for name, mode in members.items():
            (info := zipfile.ZipInfo(name)).external_attr = mode << 16
            zf.writestr(info, b"x = 1\n")
    return path


class TestWheelModesAndProbes(unittest.TestCase):
    def setUp(self) -> None:
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="w6l5_wheel_")))

    def test_executable_members_become_0755_and_special_bits_are_stripped(self) -> None:
        members = {"pkg/bridge.py": 0o100755, "pkg/setuid.py": 0o104755, "pkg/sticky.py": 0o101775, "pkg/user_x.py": 0o100700,
                   "pkg/plain.py": 0o100644, "pkg/untyped.py": 0o644}
        (dest := self.base / "dest").mkdir()
        made = probes.extract_wheel_preserving_modes(_wheel(self.base / "m.whl", members), dest)
        self.assertEqual(sorted(made), ["pkg/bridge.py", "pkg/setuid.py", "pkg/sticky.py", "pkg/user_x.py"])
        modes = {n: stat.S_IMODE((dest / n).lstat().st_mode) for n in members}
        if sys.platform != "win32": self.assertEqual({n: m for n, m in modes.items() if m & 0o111}, dict.fromkeys(made, 0o755))  # plain and untyped stay non-executable
        self.assertFalse(any(m & probes.SPECIAL_BITS for m in modes.values()), modes)
        crs.extract_wheel_safely(self.base / "m.whl", again := self.base / "again")  # the exported smoke entry point behaves the same
        if sys.platform != "win32": self.assertEqual(stat.S_IMODE((again / "pkg/setuid.py").stat().st_mode), 0o755)

    def test_unsafe_members_are_refused_before_any_write(self) -> None:
        for label, name, mode in (("traversal", "../escape.py", 0o100755), ("absolute", "/abs.py", 0o100644), ("symlink", "link.py", 0o120777),
                                  ("fifo", "pipe", 0o010644), ("device", "dev", 0o020644)):
            with self.subTest(case=label):
                (dest := self.base / f"dest_{label}").mkdir()
                whl = _wheel(self.base / f"{label}.whl", {"pkg/ok.py": 0o100755, name: mode})
                with self.assertRaises(PermissionError):
                    crs.extract_wheel_safely(whl, dest)
                self.assertEqual(list(dest.iterdir()), [])
        self.assertFalse((self.base / "escape.py").exists())

    def test_bridge_mode_errors_gate_on_the_wave6_builder(self) -> None:
        pre = _wheel(self.base / "pre.whl", {"compliahead_mcp/server.py": 0o644, "platforms/grok_plugin/scripts/run_mcp_bridge.py": 0o644})
        probes.extract_wheel_preserving_modes(pre, pkgs := self.base / "pre")
        self.assertEqual(probes.bridge_mode_errors(pre, pkgs), [])  # pre-Wave-6 builder: nothing marked, nothing required
        good = _wheel(self.base / "w6.whl", {"compliahead_mcp/server.py": 0o100755, "platforms/grok_plugin/scripts/run_mcp_bridge.py": 0o100755,
                                              "bootstrap/cli_main.py": 0o100755, "bootstrap/other.py": 0o100644})
        probes.extract_wheel_preserving_modes(good, pkgs := self.base / "w6")
        self.assertEqual(probes.bridge_mode_errors(good, pkgs), [])
        os.chmod(pkgs / "bootstrap/cli_main.py", 0o700)
        os.chmod(other := pkgs / "bootstrap/other.py", 0o4644)
        if sys.platform != "win32" and not other.lstat().st_mode & stat.S_ISUID:
            os.chmod(other, 0o1644)  # Some filesystems mask setuid. Exercise the sticky bit on a real file instead.
        if sys.platform != "win32": self.assertEqual(probes.bridge_mode_errors(good, pkgs), ["WHEEL_UNPACKED_MODE:bootstrap/cli_main.py:0o700", "WHEEL_SPECIAL_MODE_BITS:bootstrap/other.py"])
        partial = _wheel(self.base / "partial.whl", {"compliahead_mcp/server.py": 0o100755, "platforms/grok_plugin/scripts/run_mcp_bridge.py": 0o100644})
        probes.extract_wheel_preserving_modes(partial, pkgs := self.base / "partial")
        self.assertEqual(probes.bridge_mode_errors(partial, pkgs), ["WHEEL_BRIDGE_NOT_EXECUTABLE:platforms/grok_plugin/scripts/run_mcp_bridge.py"])

    def _probe(self, outputs: dict[str, tuple[int, object]], markers: bool = True, state: list | None = None, litter: bool = False) -> dict:
        pkgs, ext = self.base / "pkgs", self.base / "ext"
        _ = [d.mkdir(parents=True, exist_ok=True) for d in (pkgs / "x.dist-info", ext)]
        (pkgs / "x.dist-info/entry_points.txt").write_text("[console_scripts]\ncompliahead = bootstrap.cli_main:main\n", encoding="utf-8")
        for rel, body in (("bootstrap/cli_binder_export.py", "#"), ("bootstrap/cli_core_commands.py", "WORKSPACE_NOT_BOOTSTRAPPED"),
                          ("compliahead_mcp/nomos_mcp_server.py", "site-packages")) if markers else ():
            (pkgs / rel).parent.mkdir(parents=True, exist_ok=True)
            (pkgs / rel).write_text(body, encoding="utf-8")
        wheel = _wheel(self.base / "probe.whl", {"bootstrap/cli_main.py": 0o644})

        def launch(*args: str, cwd: Path, env: dict, stdin: str = "") -> subprocess.CompletedProcess:
            key = "mcp" if args[0] == "mcp" else args[2]
            if litter and key == "status":
                (Path(cwd) / ".nomos42_data").mkdir()
            rc, doc = outputs[key]
            out = "".join(json.dumps(r) + "\n" for r in doc) if key == "mcp" else json.dumps(doc)
            return subprocess.CompletedProcess(list(args), rc, out, "")
        states = iter(state or [{}, {}])
        return probes.run_wave6_wheel_probes(wheel, pkgs, ext, self.base, {}, launch, lambda: next(states), "m", "")

    GOOD = {"export-binder": (0, {"ok": True, "rehearsal_synthetic_tsa": True, "conformity": "NOT CLAIMED"}),
            "verify-binder": (0, {"ok": True, "integrity_ok": True, "conformity_claimed": False, "rfc3161_timestamp": {"ok": True}}),
            "status": (1, {"status": "UNINITIALIZED", "alerts": ["WORKSPACE_NOT_BOOTSTRAPPED"]}), "mcp": (0, [{"id": 1, "result": {}}, {"id": 3, "result": {}}])}

    def test_probes_gate_on_wheel_markers_then_pass(self) -> None:
        self.assertEqual(self._probe({}, markers=False), {"probes_run": ["bridge_modes"], "source_residue": [], "errors": []})
        rep = self._probe(self.GOOD)
        self.assertEqual((rep["probes_run"], rep["errors"]), (["bridge_modes", "export_binder", "uninitialized_status", "mcp_site_packages_guard"], []))

    def test_each_probe_defect_fails_closed(self) -> None:
        cases = {"export_rc": ({"export-binder": (2, {"ok": False})}, "WHEEL_EXPORT_BINDER_FAILED:"),
                 "no_synthetic_tsa": ({"export-binder": (0, {"ok": True, "conformity": "NOT CLAIMED"})}, "WHEEL_EXPORT_BINDER_FAILED:"),
                 "verify_refused": ({"verify-binder": (2, {"integrity_ok": False})}, "WHEEL_VERIFY_BINDER_FAILED:"),
                 "verify_without_tsa": ({"verify-binder": (0, {"integrity_ok": True})}, "WHEEL_VERIFY_BINDER_FAILED:"),
                 "mcp_tool_error": ({"mcp": (0, [{"id": 3, "result": {"isError": True}}])}, "WHEEL_MCP_STATUS_FAILED:"),
                 "status_crash": ({"status": (1, "Traceback")}, "WHEEL_UNINITIALIZED_STATUS_FAILED:"),
                 "status_clean": ({"status": (0, {"status": "CLEAN", "alerts": []})}, "WHEEL_UNINITIALIZED_STATUS_FAILED:"),
                 "mcp_no_reply": ({"mcp": (0, [{"id": 1, "result": {}}])}, "WHEEL_MCP_STATUS_FAILED:"),
                 "mcp_error": ({"mcp": (0, [{"id": 3, "error": {"code": -32000}}])}, "WHEEL_MCP_STATUS_FAILED:")}
        for label, (override, prefix) in cases.items():
            with self.subTest(case=label):
                errors = self._probe({**self.GOOD, **override})["errors"]
                self.assertEqual([e.split(":")[0] + ":" for e in errors], [prefix], errors)
        rep = self._probe(self.GOOD, state=[{"a": (1, 0, 0)}, {"a": (1, 0, 1), "b": (1, 0, 0)}])
        self.assertEqual((rep["source_residue"], rep["errors"]), (["a", "b"], ["WAVE6_PROBE_SOURCE_RESIDUE:['a', 'b']"]))
        (self.base / "pkgs/.nomos42_data").mkdir()
        self.assertEqual(self._probe(self.GOOD)["errors"], ["WHEEL_SITE_PACKAGES_POLLUTED:pkgs/.nomos42_data"])
        (self.base / "pkgs/.nomos42_data").rmdir()
        self.assertEqual([e.split(":")[0] for e in self._probe(self.GOOD, litter=True)["errors"]], ["WHEEL_UNINITIALIZED_STATUS_FAILED"])  # wrote into the dir

    def test_clean_room_smoke_reports_wave6_probes_with_zero_residue(self) -> None:
        listing = sorted(os.listdir(ROOT))
        smoke = crs.run_clean_room_smoke_test(ROOT)
        self.assertTrue(smoke["clean_room_verified"], smoke)
        self.assertEqual((smoke["wave6_probes"]["errors"], smoke["wave6_probes"]["source_residue"], smoke["wheel_install"]["source_residue"]), ([], [], []))
        self.assertEqual(smoke["wave6_probes"]["probes_run"][0], "bridge_modes")
        self.assertEqual(sorted(os.listdir(ROOT)), listing)


class TestLockSuitesAndOracles(unittest.TestCase):
    def test_req55_binds_the_new_files_once_in_a_canonical_lock(self) -> None:
        raw = (ROOT / "governance/REQUIREMENTS_LOCK.json").read_text(encoding="utf-8")
        self.assertEqual(raw, json.dumps(json.loads(raw), indent=2, sort_keys=True) + "\n")
        reqs = json.loads(raw)["requirements"]
        req55 = next(r for r in reqs if r["req_id"] == "REQ-55")
        self.assertEqual(sorted(r["req_id"] for r in reqs), [f"REQ-{i:02d}" for i in range(1, 56)])
        for rel in NEW_FILES:
            with self.subTest(rel=rel):
                self.assertEqual([r["req_id"] for r in reqs if rel in r["required_files"]], ["REQ-55"])
                self.assertEqual(req55["required_files"].count(rel), 1)
                self.assertTrue(_single_link(ROOT / rel))
        self.assertIn("standards.acceptance_oracles.v1_wave6_oracles:_w6_checks_ok", req55["required_python_symbols"])

    def test_w6_suites_are_admitted_in_lane_order(self) -> None:
        from tests import test_v1_wave2_lane4_readiness_and_oracles as lane4  # noqa: PLC0415

        self.assertEqual(lane4.W6_SUITES, W6_SUITES)
        self.assertEqual([n.split("_")[3] for n in W6_SUITES], [f"lane{i}" for i in range(1, 6)])
        self.assertEqual(f"tests/{W6_SUITES[4]}", SELF)
        for name in W6_SUITES:  # siblings arrive at the stage merge; each one present must be a regular file within the cap
            if os.path.lexists(fp := ROOT / "tests" / name):
                self.assertTrue(_single_link(fp) and len(fp.read_text(encoding="utf-8").splitlines()) <= 380, name)

    def test_caps_regular_files_stdlib_only_and_neutrality_flags(self) -> None:
        for rel, cap in CAPS.items():
            with self.subTest(rel=rel):
                self.assertTrue(_single_link(ROOT / rel))
                self.assertLessEqual(len((ROOT / rel).read_text(encoding="utf-8").splitlines()), cap)
        for rel in NEW_FILES[:2]:
            tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
            tops = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
            tops |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module and n.level == 0}
            self.assertEqual(tops - set(sys.stdlib_module_names) - {"__future__", "engine"}, set(), rel)
        for module in (w6, probes, v1_oracles, crs, sys.modules[__name__]):
            self.assertIs(module.inferred_anger_or_yelling, False)

    def test_twelve_of_twelve_oracles_on_root(self) -> None:
        ora = run_all_acceptance_oracles(ROOT)
        self.assertTrue(ora["all_passed"], [r for r in ora["results"] if not r["passed"]])
        self.assertEqual((ora["oracles_executed"], ora["positive_assertions"], ora["negative_falsifications"]), (12, 12, 12))


def _tags(path: Path) -> list[tuple[str, dict[str, str]]]:
    tags: list[tuple[str, dict[str, str]]] = []
    parser = html.parser.HTMLParser(convert_charrefs=True)
    parser.handle_starttag = lambda tag, attrs: tags.append((tag, {k.lower(): v or "" for k, v in attrs}))
    parser.feed(path.read_text(encoding="utf-8"))
    return tags


class TestAtlasWave6(unittest.TestCase):
    def test_wave6_copy_in_html_and_js(self) -> None:
        html_text, js = ATLAS_HTML.read_text(encoding="utf-8"), ATLAS_JS.read_text(encoding="utf-8")
        shared = ("export-binder", "RFC 3161 ZIP CLI", "MCP/REST", ".zip", "Autopilot OS-registration safety guard", "scripts/execute_signing_plan.py",
                  "UNVERIFIED_HYPOTHESIS here until the stage merge runs", "tests/test_v1_w6_lane1..4_*.py", "PENDING HUMAN CREDENTIALS", *NEW_FILES,
                  "55/55", "21/21", "12/12", "Conformity: NOT CLAIMED")
        for text, extra in ((html_text, ("WAVE-6 Convergence", "seq_no = 45 -&gt; 46 -&gt; 47 -&gt; 48")), (js, ("WAVE-6 CONVERGENCE", "seq_no = 45 -> 46 -> 47 -> 48"))):
            for needle in (*shared, *extra):
                with self.subTest(needle=needle):
                    self.assertIn(needle, text)
            for stale in ("Conformity: CLAIMED", "seq_no = 47 sealed", "seq_no = 48 sealed", "lanes 1–4 verified"):
                self.assertNotIn(stale, text)
        for sentence in re.split(r"(?<=[.;])\s+", html.unescape(re.sub(r"<[^>]+>", "", html_text)) + "\n" + js):  # lanes 1-4 are never called verified
            if "execute_signing_plan.py" in sentence:
                self.assertIn("UNVERIFIED_HYPOTHESIS", sentence)
        present = re.search(r'"s1-present": \{[^\n]*', js).group(0)
        self.assertIn('"readiness/clean_room_v1_probes.py"', present)
        self.assertIn('"standards/acceptance_oracles/v1_wave6_oracles.py"', present)

    def test_one_strict_csp_zero_inline_and_zero_external_requests(self) -> None:
        tags, low = _tags(ATLAS_HTML), ATLAS_HTML.read_text(encoding="utf-8").lower()
        self.assertEqual([a["content"] for t, a in tags if t == "meta" and a.get("http-equiv", "").lower() == "content-security-policy"], [CSP])
        self.assertEqual([t for t, a in tags if t == "style" or (t == "script" and a.get("src") != "architecture_atlas.js")], [])
        self.assertFalse(any("style" in a or any(k.startswith("on") for k in a) for _, a in tags))
        refs = [a[k] for t, a in tags for k in ("src", "href") if t in ("script", "link", "img", "iframe", "source") and k in a]
        self.assertTrue(refs and all(r and "//" not in r and ":" not in r for r in refs), refs)
        for banned in ("style=", "@import", "fonts.googleapis", "cdn.", "https://unpkg", "jsdelivr"):
            self.assertNotIn(banned, low)
        js = ATLAS_JS.read_text(encoding="utf-8")
        for banned in ("fetch(", "XMLHttp" + "Request", "Web" + "Socket", "inner" + "HTML", "ev" + "al(", "http" + "://"):
            self.assertNotIn(banned, js)


if __name__ == "__main__":
    unittest.main()
