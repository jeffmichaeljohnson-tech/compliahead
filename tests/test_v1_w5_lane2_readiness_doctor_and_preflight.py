"""Wave-5 Lane T2: `category_b_readiness_doctor.py`, store preflight rehearsal/refusals, and MCP registry `org.compliahead/compliahead`.
Conformity: NOT CLAIMED. Tests measure repository files and local runs only: HTTPS transport is faked (no test reaches
compliahead.org), the offline rehearsal runs once with sockets disabled in-process, and modified workspaces are temp copies."""

import ast, base64, contextlib, hashlib, io, json, os, re, shutil, stat, subprocess, sys, tempfile, unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [] if str(ROOT) in sys.path else [str(ROOT)]

from bootstrap import cli_v1_helpers as helpers  # noqa: E402
from bootstrap.authority_signer import generate_private_pem, public_point_from_pem  # noqa: E402
from bootstrap.cli_main import build_parser  # noqa: E402
from bootstrap.cli_v1_commands import DOCTOR_SIGNING_FLAGS, V1_SUBCOMMANDS  # noqa: E402
from engine.integrity_ledger import IMMUTABLE_PROTECTED_PREFIXES, is_immutable_protected_path  # noqa: E402
from engine.p256_verify import p256_key_id  # noqa: E402
from scripts import category_b_domain_and_store_preflight as pre, category_b_readiness_doctor as doc  # noqa: E402

inferred_anger_or_yelling: bool = False
PY = "/opt/homebrew/bin/python3" if os.path.isfile("/opt/homebrew/bin/python3") else sys.executable
THIS = "tests/test_v1_w5_lane2_readiness_doctor_and_preflight.py"
OWNED = {"scripts/category_b_domain_and_store_preflight.py": 365, "scripts/category_b_readiness_doctor.py": 340, "bootstrap/cli_v1_commands.py": 380,
         "bootstrap/cli_v1_helpers.py": 240, "bootstrap/cli_subcommands.py": 380, "platforms/mcp_registry/server.json": 10_000,
         "platforms/mcp_registry/registry_submission.server.json": 10_000, "tests/test_v1_nw_lane2_runners_ports_and_preflight.py": 380, THIS: 380}
SIGNING_ENV = ("APPLE_TEAM_ID", "COMPLIAHEAD_APPLE_TEAM_ID", "COMPLIAHEAD_ANDROID_CERT_SHA256", "NOMOS_ANDROID_SHA256_CERT_FINGERPRINTS", "TAURI_SIGNING_PUBLIC_KEY_B64")
FP1, FP2 = ":".join(["AB"] * 32), ":".join(["CD"] * 32)
MINISIGN_LINE = base64.b64encode(b"Ed" + bytes(range(1, 9)) + hashlib.sha256(b"fixture-minisign").digest()).decode()  # alg + key ID + key
TAURI = base64.b64encode(f"untrusted comment: minisign public key: 0807060504030201\n{MINISIGN_LINE}\n".encode()).decode()
READY_ENV = {"APPLE_TEAM_ID": "ABCDE12345", "COMPLIAHEAD_ANDROID_CERT_SHA256": f"{FP1},{FP2}", "TAURI_SIGNING_PUBLIC_KEY_B64": TAURI}
MINI = ("governance/brand_tokens.json", *doc.REGISTRY_FILES, doc.SQL_CANDIDATES[1], *(rel for rel, _rx in doc.DIGEST_FILES.values()),
        *(f"platforms/{p}_plugin/{n}" for p in pre.FIXTURE_PLUGINS for n in (".mcp.json", "scripts/run_mcp_bridge.py")))


def _env(ws: Path, **extra: str) -> dict[str, str]:
    """A child environment with no signing input and no proxy; `COMPLIAHEAD_ROOT` pins the CLI to `ws`."""
    keep = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "SYSTEMROOT", "NOMOS42_OPENSSL_PATH")}
    return {**keep, "HOME": str(ws.parent), "COMPLIAHEAD_ROOT": str(ws), **extra}


def _run(argv: list[str], ws: Path, **extra: str) -> tuple[int, str]:
    proc = subprocess.run([PY, "-I", *argv], capture_output=True, text=True, env=_env(ws, **extra), timeout=600, check=False)
    return proc.returncode, proc.stdout + ("" if proc.returncode in (0, 1, 2) else proc.stderr[-1500:])


def _copy_repo(dst: Path) -> Path:
    return Path(shutil.copytree(ROOT, dst / "ws", ignore=shutil.ignore_patterns("__pycache__", ".nomos42_data", ".compliahead_data", ".git", "node_modules")))


def _mini_ws(dst: Path) -> Path:
    ws = dst / "mini"
    for rel in MINI:
        (dst_f := ws / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, dst_f)
        if rel in {r for r, _rx in doc.DIGEST_FILES.values()}:
            dst_f.write_text(re.sub(r'(?i)(sha256\s+"|InstallerSha256:\s*")[0-9a-f]{64}(")', rf'\g<1>{doc.ZERO_DIGEST}\g<2>', dst_f.read_text(encoding="utf-8"), count=1), encoding="utf-8")
    return ws


def _make_ready(ws: Path, keygen_root: Path) -> None:
    """Non-zero synthetic release digests and an enrolled P-256 public key; key material is created outside `ws`."""
    for rel, _rx in doc.DIGEST_FILES.values():
        (ws / rel).write_text((ws / rel).read_text(encoding="utf-8").replace(doc.ZERO_DIGEST, hashlib.sha256(rel.encode()).hexdigest()), encoding="utf-8")
    keygen_root.mkdir(exist_ok=True)
    qx, qy = public_point_from_pem(keygen_root, generate_private_pem(keygen_root))
    pub = {"alg": "ES256", "qx": qx, "qy": qy, "key_id": p256_key_id(qx, qy)}
    (ws / "governance/fim_authority_pub.json").write_text(json.dumps(pub), encoding="utf-8")


def _no_residue(case: unittest.TestCase, ws: Path) -> None:
    case.assertEqual([n for n in (".nomos42_data", ".compliahead_data") if os.path.lexists(ws / n)], [], ws)


def setUpModule() -> None:
    global COPY  # one full repository copy shared by the subprocess tests
    unittest.addModuleCleanup((mod_tmp := tempfile.TemporaryDirectory()).cleanup)
    COPY = _copy_repo(Path(os.path.realpath(mod_tmp.name)))


class TestPreflightHelpAndOfflineFixtures(unittest.TestCase):
    def setUp(self) -> None:  # in-process `pre.main` sets umask 0o077; the runner's umask comes back afterwards
        self.addCleanup(os.umask, os.umask(0o077))

    def test_help_exits_0_with_usage_and_no_side_effect(self) -> None:
        for flag in ("-h", "--help"):
            code, out = _run([str(COPY / "scripts/category_b_domain_and_store_preflight.py"), flag], COPY)
            with self.subTest(flag=flag):
                self.assertEqual(code, 0, out)
                self.assertTrue(out.startswith("usage: category_b_domain_and_store_preflight.py [-h]"))
                self.assertTrue(all(f in out for f in (*pre.CLI_FLAGS, *pre.CLI_OPTIONS)))
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            self.assertEqual(pre.main(["--workspace", str(COPY), "--help", "--bogus"]), 0)  # help returns once reached; later arguments are not parsed
        self.assertEqual(buf.getvalue(), pre.USAGE)
        _no_residue(self, COPY)

    def test_offline_fixtures_with_applinks_exit_0_in_fresh_copy_with_zero_residue(self) -> None:
        code, out = _run([str(COPY / "scripts/category_b_domain_and_store_preflight.py"), "--offline-fixtures", "--include-applinks"], COPY)
        self.assertEqual(code, 0, out)
        rep = json.loads(out)
        self.assertEqual((rep["ok"], rep["passed"], rep["mode"], rep["live_credentials_verified"], rep["conformity"]),
                         (True, True, "OFFLINE_FIXTURES_REHEARSAL", False, "NOT CLAIMED"))
        self.assertEqual((rep["archives_expected"], rep["failures"], rep["extra_failures"], rep["fixture_dir_removed"]), (13, {}, {}, True))
        self.assertEqual((rep["fixture_team_id"], sorted(rep["written"])), ("A1B2C3D4E5", ["apple_app_site_association", "assetlinks", "claude_marketplace_submission"]))
        self.assertTrue(rep["mcp_dns_txt"].startswith("v=MCPv1; k=ed25519; p="))
        self.assertFalse(any(os.path.lexists(p) for p in rep["written"].values()))  # every rehearsal output was removed with the temp dir
        _no_residue(self, COPY)

    def test_rehearsal_checks_can_fail_so_a_pass_is_meaningful(self) -> None:
        seen: list[bool] = []
        real_aasa = pre.verify_apple_app_site_association

        def spy(doc_: object, team: str, ids: tuple, require: bool = True) -> list:
            seen.append(require)
            return real_aasa(doc_, team, ids, require)
        probes = ((mock.patch.object(pre, "verify_apple_app_site_association", side_effect=spy), None),
                  (mock.patch.object(pre, "check_plugin_bridge_paths", return_value=["PROBE"]), "plugin_bridge:grok"),
                  (mock.patch.object(pre, "rehearse_signed_updater_manifest", return_value=["PROBE"]), "updater_manifest"),
                  (mock.patch.object(pre, "verify_android_assetlinks", return_value=["PROBE"]), "assetlinks"))
        for patcher, key in probes:
            with self.subTest(failing=key), patcher, contextlib.redirect_stdout(io.StringIO()) as buf:
                code = pre.main(["--workspace", str(COPY), "--offline-fixtures", "--include-applinks"])
            rep = json.loads(buf.getvalue())
            self.assertEqual((code, rep["ok"]), (0, True) if key is None else (1, False))
            self.assertTrue(key is None or rep["extra_failures"][key])
        self.assertEqual(seen, [True])  # `--include-applinks` makes `applinks` coverage mandatory, not optional
        no_socket = [mock.patch(f"socket.{n}", side_effect=AssertionError("network")) for n in ("socket.connect", "getaddrinfo", "create_connection")]
        with no_socket[0], no_socket[1], no_socket[2], contextlib.redirect_stdout(io.StringIO()) as buf:  # no connection from this process
            self.assertEqual(pre.main(["--workspace", str(COPY), "--offline-fixtures"]), 0)
        self.assertEqual(json.loads(buf.getvalue())["extra_failures"], {})
        _no_residue(self, COPY)

    def test_live_mode_refusals_and_offline_live_input_conflicts_exit_2(self) -> None:
        zero_key, short_key = base64.b64encode(bytes(32)).decode(), base64.b64encode(bytes(range(1, 32))).decode()
        conflicts = tuple((["--offline-fixtures", flag, "x"], f"ValueError:OFFLINE_FIXTURES_CONFLICT:{flag}") for flag in pre.LIVE_INPUTS)
        empty = tuple(([flag, ""], f"EMPTY_VALUE_REFUSED:{flag}") for flag in pre.LIVE_INPUTS)  # e.g. `--apple-team-id "$UNSET"`
        cases = ((["--apple-team-id", " ", "--include-applinks"], "EMPTY_VALUE_REFUSED"), (["--include-applinks"], "REQUIRE_APPLE_TEAM_ID"),
                 (["--apple-team-id", "0000000000"], "APPLE_TEAM_ID"), (["--android-cert-sha256", f"{FP1},{FP1.lower()}"], "ANDROID_CERT_SHA256_DUPLICATE"),
                 (["--android-cert-sha256", "AB:CD"], "ANDROID_CERT_SHA256"), (["--android-cert-sha256", ":".join(["00"] * 32)], "ANDROID_CERT_SHA256"),
                 (["--mcp-ed25519-pubkey-b64", zero_key], "ALL_ZERO"), (["--mcp-ed25519-pubkey-b64", short_key], "MUST_BE_32_BYTES"),
                 (["--mcp-ed25519-pubkey-b64", "%%%"], "Error"), *empty, *conflicts)
        with tempfile.TemporaryDirectory() as tmp:
            for argv, needle in cases:
                prefix = [] if argv[0] in ("--dist-dir", "--offline-fixtures") else ["--dist-dir", str(Path(tmp) / "dist")]
                with self.subTest(argv=argv), contextlib.redirect_stdout(io.StringIO()) as buf:
                    code = pre.main(["--workspace", str(COPY), *prefix, *argv])
                self.assertEqual(code, 2, buf.getvalue())
                self.assertIn(needle, json.loads(buf.getvalue())["error"])
            with contextlib.redirect_stdout(io.StringIO()) as buf:  # a broken bridge keeps its locked exit 1 (non-zero), and live output has no `mode`
                code = pre.main(["--workspace", str(COPY), "--dist-dir", str(Path(tmp) / "dist"), "--plugin-dir", tmp])
            rep = json.loads(buf.getvalue())
        self.assertEqual((code, rep["passed"], rep["extra_failures"]["plugin_bridge"], "mode" in rep), (1, False, ["PLUGIN_MCP_JSON_MISSING_SYMLINKED_OR_EMPTY"], False))

    @unittest.skipUnless(os.path.isfile("/usr/bin/openssl") or sys.platform == "win32", "openssl is required")
    def test_updater_rehearsal_signs_verifies_and_stays_in_scratch(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(os.path.realpath(raw))
            (art := tmp / "artifact.bin").write_bytes(b"fixture artifact\n")
            (scratch := tmp / "scratch").mkdir(mode=0o700)
            self.assertEqual(helpers.rehearse_signed_updater_manifest(scratch, art, "23.0.2"), [])
            if sys.platform != "win32": self.assertEqual(stat.S_IMODE(os.lstat(scratch / "updater_fixture_key.pem").st_mode), 0o600)
            self.assertTrue((scratch / "signer/.nomos42_data/tmp").is_dir() and json.loads((scratch / "latest.json").read_text())["version"] == "23.0.2")
            real = helpers.importlib.import_module("apps.desktop_shell.updater_verifier").verify_update
            cases = (("23.0", contextlib.nullcontext(), "VERSION"),  # the builder refuses a non-semver version
                     ("23.0.2", mock.patch("apps.desktop_shell.updater_verifier.verify_update", side_effect=lambda m, p, a, c, k: real(m, p, a + b"x", c, k)),
                      "DIGEST_MISMATCH"),  # artifact bytes changed after signing
                     ("23.0.2", mock.patch("bootstrap.authority_signer.generate_private_pem", side_effect=subprocess.TimeoutExpired("openssl", 30)), "TimeoutExpired"))
            for n, (version, patcher, needle) in enumerate(cases):
                (scratch2 := tmp / f"s{n}").mkdir(mode=0o700)
                with self.subTest(needle=needle), patcher:
                    out = helpers.rehearse_signed_updater_manifest(scratch2, art, version)
                self.assertTrue(len(out) == 1 and out[0].startswith("UPDATER_FIXTURE_REHEARSAL_FAILED:") and needle in out[0], out)


class TestReadinessDoctor(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(os.path.realpath(self.enterContext(tempfile.TemporaryDirectory())))

    def _doctor(self, ws: Path, env: dict | None = None, **kw: object) -> tuple[int, dict]:
        return doc.run_readiness_doctor(ws, env={} if env is None else env, **kw)  # type: ignore[arg-type]

    def test_default_audit_exits_0_and_lists_pending_human_ceremonies(self) -> None:
        code, rep = self._doctor(ws := _mini_ws(self.tmp))
        self.assertEqual((code, rep["ok"], rep["production_ready"], rep["structural_failures"]), (0, True, False, []))
        self.assertEqual((rep["live_credentials_verified"], rep["conformity"], rep["network_used"], rep["mode"]), (False, "NOT CLAIMED", False, "LOCAL_AUDIT"))
        self.assertEqual(rep["pending_human_ceremonies"], [
            "AUTHORITY_P256_KEY_NOT_ENROLLED", "SIGNING_INPUT_UNSET:apple_team_id", "SIGNING_INPUT_UNSET:android_cert_sha256",
            "SIGNING_INPUT_UNSET:tauri_signing_public_key_b64", "HOMEBREW_SHA256_ALL_ZERO_PLACEHOLDER:platforms/homebrew/compliahead-studio.rb",
            "WINGET_SHA256_ALL_ZERO_PLACEHOLDER:platforms/winget/CompliAhead.Studio.installer.yaml"])
        self.assertEqual(rep["tiers"]["tier_1_domain_and_edge"]["zk_shadow_sql"], "cloud/supabase/migrations/001_zk_braid_shadow_rls.sql")
        self.assertEqual((rep["epistemic_basis"]["live_edge"], rep["not_checked"]), ("NOT_PROBED", [*doc.NOT_CHECKED, "LIVE_EDGE", "LIVE_WELL_KNOWN_CONTENT"]))
        self.assertEqual(self._doctor(ws, require_production_ready=True)[0], 2)
        _no_residue(self, ws)

    def test_require_production_ready_passes_only_when_every_ceremony_is_done(self) -> None:
        _make_ready(ws := _mini_ws(self.tmp), self.tmp / "keygen")
        code, rep = self._doctor(ws, dict(READY_ENV), require_production_ready=True)
        self.assertEqual((code, rep["production_ready"], rep["pending_human_ceremonies"], rep["structural_failures"]), (0, True, [], []))
        self.assertNotIn(FP1, json.dumps(rep))  # signing inputs are shape-checked and reported by source, never echoed
        self.assertEqual(rep["tiers"]["tier_2_signing_ceremonies"]["signing_inputs"]["apple_team_id"], {"source": "env:APPLE_TEAM_ID", "well_formed": True})
        self.assertTrue(set(doc.NOT_CHECKED) <= set(rep["not_checked"]))  # `production_ready` never covers these
        undo = {"AUTHORITY_P256_KEY_NOT_ENROLLED": lambda: (ws / "governance/fim_authority_pub.json").unlink(),
                "HOMEBREW_SHA256_ALL_ZERO_PLACEHOLDER": lambda: (p := ws / doc.DIGEST_FILES["homebrew"][0]).write_text(re.sub(r'sha256 "[0-9a-f]{64}"', f'sha256 "{doc.ZERO_DIGEST}"', p.read_text(encoding="utf-8"), count=1), encoding="utf-8")}
        for name, value, want in (("APPLE_TEAM_ID", "", "SIGNING_INPUT_UNSET:apple_team_id"), ("APPLE_TEAM_ID", "abc", "SIGNING_INPUT_INVALID:apple_team_id"),
                                  ("COMPLIAHEAD_ANDROID_CERT_SHA256", f"{FP1},{FP1}", "SIGNING_INPUT_DUPLICATE:android_cert_sha256"),
                                  ("COMPLIAHEAD_ANDROID_CERT_SHA256", ":".join(["00"] * 32), "SIGNING_INPUT_INVALID:android_cert_sha256"),
                                  ("TAURI_SIGNING_PUBLIC_KEY_B64", "!!", "SIGNING_INPUT_INVALID:tauri_signing_public_key_b64"),
                                  ("TAURI_SIGNING_PUBLIC_KEY_B64", base64.b64encode(b"hello").decode(), "SIGNING_INPUT_INVALID:tauri_signing_public_key_b64"),
                                  ("TAURI_SIGNING_PUBLIC_KEY_B64", base64.b64encode(b"Ed" + bytes(40)).decode(), "SIGNING_INPUT_INVALID:tauri_signing_public_key_b64")):
            with self.subTest(env=name, value=value):
                code, rep = self._doctor(ws, {**READY_ENV, name: value}, require_production_ready=True)
                self.assertEqual((code, rep["pending_human_ceremonies"]), (2, [want]))
        self.assertEqual(self._doctor(ws, {**READY_ENV, "TAURI_SIGNING_PUBLIC_KEY_B64": MINISIGN_LINE}, require_production_ready=True)[0], 0)  # bare key line
        cli = {"--apple-team-id": "ZYXWV98765"}  # an explicit CLI value outranks the environment
        self.assertEqual(self._doctor(ws, {**READY_ENV, "APPLE_TEAM_ID": ""}, cli_inputs=cli)[1]["tiers"]["tier_2_signing_ceremonies"]["signing_inputs"]["apple_team_id"]["source"], "cli")
        for want, action in undo.items():
            with self.subTest(undo=want):
                action()
                code, rep = self._doctor(ws, dict(READY_ENV), require_production_ready=True)
                self.assertTrue(code == 2 and any(p.startswith(want) for p in rep["pending_human_ceremonies"]), rep["pending_human_ceremonies"])
        _no_residue(self, ws)

    def test_structural_corruption_exits_2(self) -> None:
        def edit_json(rel: str, **change: object):
            return lambda ws: (ws / rel).write_text(json.dumps({**json.loads((ws / rel).read_text(encoding="utf-8")), **change}), encoding="utf-8")
        srv, sub = doc.REGISTRY_FILES
        bridge, pub, BAD_PUB = "platforms/cursor_plugin/scripts/run_mcp_bridge.py", "governance/fim_authority_pub.json", "AUTHORITY_PUB_INVALID_ES256_KEY"
        cases = ((edit_json(srv, name="io.github.compliahead/compliance-gate"), f"MCP_REGISTRY_NAMESPACE_MISMATCH:{srv}"),
                 (edit_json(sub, version="22.0.0"), f"MCP_REGISTRY_VERSION_MISMATCH:{sub}"),
                 (edit_json(srv, remotes=[{"type": "streamable-http", "url": "https://example.org/mcp"}]), f"MCP_REGISTRY_REMOTE_MISMATCH:{srv}"),
                 (lambda ws: (ws / sub).unlink(), f"MCP_REGISTRY_MISSING:{sub}"),
                 (lambda ws: ((ws / srv).unlink(), (ws / srv).symlink_to(ROOT / srv)), f"MCP_REGISTRY_SYMLINK:{srv}"),  # temp copy only
                 (lambda ws: (ws / "elsewhere.json").hardlink_to(ws / sub), f"MCP_REGISTRY_HARDLINK:{sub}"),  # temp copy only
                 (lambda ws: os.chmod(ws / bridge, 0o644), f"PLUGIN_BRIDGE_MODE_NOT_0755:{bridge}:644"),
                 (lambda ws: (ws / bridge).unlink(), f"PLUGIN_BRIDGE_MISSING:{bridge}"),
                 (lambda ws: (ws / doc.SQL_CANDIDATES[1]).unlink(), "ZK_SHADOW_SQL_MISSING"),
                 (lambda ws: (ws / doc.DIGEST_FILES["winget"][0]).write_text('InstallerSha256: "xyz"\n', encoding="utf-8"), "WINGET_SHA256_MALFORMED"),
                 (lambda ws: (ws / doc.DIGEST_FILES["homebrew"][0]).write_bytes(b'  sha256 "\xff\xfe"\n'), "RELEASE_MANIFEST_UNREADABLE"),
                 (edit_json("governance/brand_tokens.json", version="23.0"), "MCP_REGISTRY_VERSION_MISMATCH"),
                 (lambda ws: (ws / pub).write_text(json.dumps({"alg": "ES256", "key_id": "f" * 32, "qx": "1" * 64, "qy": "2" * 64})), BAD_PUB),
                 (lambda ws: (ws / pub).write_text(json.dumps({"alg": "ES256", "qx": "1" * 64, "qy": "2" * 64, "key_id": p256_key_id("1" * 64, "2" * 64)})),
                  BAD_PUB),  # `key_id` matches, but (qx, qy) is not a P-256 point
                 (lambda ws: (_make_ready(ws, ws.parent / "keygen"), edit_json(pub, alg="RS256")(ws)), BAD_PUB))
        for n, (mutate, want) in enumerate(c for c in cases if not (sys.platform == "win32" and c[1].startswith("PLUGIN_BRIDGE_MODE_NOT_0755"))):
            with self.subTest(want=want):
                mutate(ws := _mini_ws(self.tmp / str(n)))
                code, rep = self._doctor(ws)
                self.assertEqual((code, rep["ok"], rep["production_ready"]), (2, False, False))
                self.assertTrue(any(f.startswith(want) for f in rep["structural_failures"]), rep["structural_failures"])
        ws = _mini_ws(self.tmp / "crash")
        with mock.patch.object(doc, "load_brand_tokens", side_effect=RuntimeError("probe")):  # a crashing tier is reported, not raised
            self.assertEqual(self._doctor(ws)[1]["structural_failures"], ["TIER_ERROR:tier_3_marketplace_bundles:RuntimeError"])
        claims_live = subprocess.CompletedProcess([], 0, '{"ok": true, "live_credentials_verified": true}', "")  # a child claiming live credentials fails too
        for child, error in ((mock.Mock(side_effect=subprocess.TimeoutExpired("python3", 900)), "TimeoutExpired:"),
                             (mock.Mock(return_value=subprocess.CompletedProcess([], 0, "not json", "")), "JSONDecodeError:"), (mock.Mock(return_value=claims_live), "None")):
            with self.subTest(error=error), mock.patch.object(doc.subprocess, "run", child):
                code, rep = self._doctor(ws, offline_fixtures=True)
            self.assertEqual((code, rep["structural_failures"]), (2, ["OFFLINE_FIXTURES_REHEARSAL_FAILED"]))
            self.assertTrue(str(rep["tiers"]["tier_3_marketplace_bundles"]["rehearsal"]["error"]).startswith(error))
        self.assertEqual(child.call_args.kwargs["env"].keys() - {"PATH", "HOME", "TMPDIR", "LANG", "SYSTEMROOT", "NOMOS42_OPENSSL_PATH"}, set())  # no signing variable reaches the child

    def test_rehearsal_runs_in_a_child_and_any_change_below_existing_data_is_residue(self) -> None:
        (ws := _copy_repo(self.tmp)).joinpath(".nomos42_data/anchors").mkdir(parents=True)
        (ws / ".nomos42_data/anchors/keep.json").write_text("{}", encoding="utf-8")
        self.addCleanup(os.umask, os.umask(0o022))
        code, rep = self._doctor(ws, offline_fixtures=True)
        self.assertEqual((code, os.umask(0o022), rep["tiers"]["tier_3_marketplace_bundles"]["rehearsal"]["ok"]), (0, 0 if sys.platform == "win32" else 0o022, True))  # umask 0o077 stayed in the child
        stray = lambda *a, real=pre.run_store_submission_preflight: ((ws / ".nomos42_data/anchors/stray.json").write_text("{}"), real(*a))[1]  # noqa: E731
        with mock.patch.object(pre, "run_store_submission_preflight", side_effect=stray), contextlib.redirect_stdout(io.StringIO()) as buf:
            code = pre.main(["--workspace", str(ws), "--offline-fixtures"])
        self.assertEqual((code, json.loads(buf.getvalue())["extra_failures"].get("workspace_residue")), (1, [".nomos42_data"]))

    def test_live_probes_run_only_with_online_and_use_the_guarded_transport(self) -> None:
        ws = _mini_ws(self.tmp)
        with mock.patch("cloud.https_transport_guard.safe_https_request", side_effect=AssertionError("network")) as guard:
            self.assertEqual(self._doctor(ws)[1]["tiers"]["tier_1_domain_and_edge"]["edge_probes"], {})
            guard.assert_not_called()
        with mock.patch("cloud.https_transport_guard.safe_https_request", return_value=(200, {}, b"{}")) as guard:
            code, rep = self._doctor(ws, online=True)
        self.assertEqual(sorted(c.args[0] for c in guard.call_args_list), sorted(doc.EDGE_PROBES.values()))
        self.assertTrue(all(c.kwargs == {"timeout": 5} and c.args[0].startswith("https://compliahead.org/") for c in guard.call_args_list))
        self.assertEqual((code, rep["network_used"], rep["epistemic_basis"]["live_edge"]), (0, True, "VERIFIED_PRIMARY_FACT"))
        self.assertFalse([p for p in rep["pending_human_ceremonies"] if p.startswith("TIER1_")])
        for fetch, failed in ((lambda url, timeout: (301, {}, b""), 3), (lambda url, timeout: (200, {}, b"<html>"), 2),
                              (mock.Mock(side_effect=ValueError("REDIRECT_REFUSED")), 3), (mock.Mock(side_effect=ConnectionError()), 3)):
            rep = self._doctor(ws, online=True, fetch=fetch)[1]
            self.assertEqual(len([p for p in rep["pending_human_ceremonies"] if p.startswith("TIER1_EDGE_PROBE_FAILED:")]), failed)
            self.assertEqual(rep["epistemic_basis"]["live_edge"], "PROBE_INCOMPLETE")  # a failed probe is never labelled verified
        _no_residue(self, ws)

    def test_served_well_known_documents_are_checked_against_valid_signing_inputs(self) -> None:
        ws = _mini_ws(self.tmp)
        def served(team: str, certs: str) -> object:  # noqa: E306
            docs = {"apple_app_site_association": pre.build_apple_app_site_association(team, pre.IOS_BUNDLE_ID),
                    "assetlinks": pre.build_android_assetlinks(certs), "health": {}}
            by_url = {url: json.dumps(docs[name]).encode() for name, url in doc.EDGE_PROBES.items()}
            return lambda url, timeout: (200, {}, by_url[url])
        rep = self._doctor(ws, dict(READY_ENV), online=True, fetch=served("ABCDE12345", f"{FP1},{FP2}"))[1]
        self.assertEqual({n: p["content"] for n, p in rep["tiers"]["tier_1_domain_and_edge"]["edge_probes"].items()},
                         {"apple_app_site_association": "MATCHES_SIGNING_INPUTS", "assetlinks": "MATCHES_SIGNING_INPUTS", "health": "NOT_CHECKED"})
        self.assertEqual((rep["epistemic_basis"]["live_edge"], rep["not_checked"]), ("VERIFIED_PRIMARY_FACT", list(doc.NOT_CHECKED)))
        code, rep = self._doctor(ws, dict(READY_ENV), online=True, fetch=served("ZYXWV98765", FP2))
        self.assertEqual([p for p in rep["pending_human_ceremonies"] if p.startswith("TIER1_")],
                         ["TIER1_EDGE_CONTENT_MISMATCH:apple_app_site_association", "TIER1_EDGE_CONTENT_MISMATCH:assetlinks"])
        self.assertEqual((code, rep["epistemic_basis"]["live_edge"]), (0, "PROBE_INCOMPLETE"))
        self.assertFalse([v for v in ("ABCDE12345", "ZYXWV98765", FP1, FP2) if v in json.dumps(rep)])  # problem codes only, values stripped
        rep = self._doctor(ws, {}, online=True, fetch=served("ZYXWV98765", FP2))[1]  # no valid input: nothing to compare against
        self.assertEqual({p["content"] for p in rep["tiers"]["tier_1_domain_and_edge"]["edge_probes"].values()}, {"NOT_CHECKED"})

    def test_cli_wrapper_default_offline_fixtures_and_release_gate(self) -> None:
        wrapper = str(COPY / "compliahead")
        for argv, want in ((["readiness-doctor"], (0, True, "LOCAL_AUDIT")), (["readiness-doctor", "--offline-fixtures"], (0, True, "OFFLINE_FIXTURES_REHEARSAL")),
                           (["readiness-doctor", "--require-production-ready"], (2, False, "LOCAL_AUDIT"))):
            code, out = _run([wrapper, *argv], COPY)
            with self.subTest(argv=argv):
                rep = json.loads(out)
                self.assertEqual((code, rep["ok"], rep["mode"]), want, out[-2000:])
                self.assertEqual((rep["live_credentials_verified"], rep["conformity"], rep["structural_failures"]), (False, "NOT CLAIMED", []))
                self.assertTrue(argv[-1] != "--offline-fixtures" or rep["tiers"]["tier_3_marketplace_bundles"]["rehearsal"]["ok"])
                self.assertTrue(argv[-1] != "--require-production-ready" or "SIGNING_INPUT_UNSET:apple_team_id" in rep["pending_human_ceremonies"])
        _no_residue(self, COPY)
        _make_ready(ready := _mini_ws(self.tmp), self.tmp / "keygen")
        code, out = _run([wrapper, "readiness-doctor", "--require-production-ready"], ready, **READY_ENV)
        self.assertEqual((code, json.loads(out)["production_ready"]), (0, True), out[-2000:])
        code, out = _run([str(COPY / "scripts/category_b_readiness_doctor.py"), "--workspace", str(ready), "--require-production-ready"], ready)
        self.assertEqual((code, json.loads(out)["pending_human_ceremonies"][0]), (2, "SIGNING_INPUT_UNSET:apple_team_id"))  # env cleared
        _no_residue(self, ready)


class TestRegistryCliWiringAndHygiene(unittest.TestCase):
    def test_both_registry_manifests_bind_to_compliahead_org(self) -> None:
        srv, sub = (json.loads((ROOT / rel).read_text(encoding="utf-8")) for rel in doc.REGISTRY_FILES)
        for d in (srv, sub):
            self.assertEqual((d["name"], d["version"], d["remotes"][0]["url"]), ("org.compliahead/compliahead", "23.17.1", "https://compliahead.org/mcp"))
            self.assertEqual((d["repository"], d["packages"][0]["identifier"]), ({"url": "https://github.com/jeffmichaeljohnson-tech/compliahead", "source": "github"}, "compliahead"))
        self.assertEqual(srv["transports"], [{"type": "stdio", "command": "python3", "args": ["-I", "-m", "compliahead_mcp.compliahead_mcp_server"]},
                                             {"type": "streamable-http", "url": "https://compliahead.org/mcp"}])
        proc = subprocess.run([PY, "-I", str(ROOT / "bootstrap/brand_sync.py"), "--check"], capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout[-1500:] + proc.stderr[-1500:])

    def test_readiness_doctor_is_a_v1_subcommand_with_matching_flags(self) -> None:
        self.assertEqual(list(V1_SUBCOMMANDS)[-1], "readiness-doctor")
        self.assertEqual(V1_SUBCOMMANDS["readiness-doctor"].__name__, "cmd_readiness_doctor")
        self.assertEqual(DOCTOR_SIGNING_FLAGS, tuple(flag for flag, _keys in doc.SIGNING_INPUTS.values()))
        self.assertEqual(SIGNING_ENV, tuple(k for _flag, keys in doc.SIGNING_INPUTS.values() for k in keys))  # the env names are a contract
        parser = build_parser()
        self.assertIn("readiness-doctor", parser.format_help())
        a = parser.parse_args(["readiness-doctor", "--offline-fixtures", "--apple-team-id", "ABCDE12345"])
        self.assertEqual((a.offline_fixtures, a.online, doc.cli_inputs_from_args(a)["--apple-team-id"]), (True, False, "ABCDE12345"))
        self.assertIn("readiness-doctor", (ROOT / "bootstrap/cli_subcommands.py").read_text(encoding="utf-8"))

    def test_owned_files_are_regular_unprotected_capped_and_neutral(self) -> None:
        for rel, cap in OWNED.items():
            path, text = ROOT / rel, (ROOT / rel).read_text(encoding="utf-8")
            with self.subTest(path=rel):
                self.assertIs(is_immutable_protected_path(rel, IMMUTABLE_PROTECTED_PREFIXES), False)
                self.assertTrue(path.is_file() and not path.is_symlink() and os.lstat(path).st_nlink == 1)
                self.assertLessEqual(len(text.splitlines()), cap)
                self.assertTrue(not rel.endswith(".py") or "inferred_anger_or_yelling: bool = False" in text)
                hosts = set(re.findall("ht" + r"tp://(\[[^\]]*\]|[^/:\s\"'\]]+)", text))  # every owned file; loopback hosts only
                self.assertLessEqual(hosts, {"localhost", "127.0.0.1", "[::1]"}, rel)
        if sys.platform != "win32": self.assertEqual(stat.S_IMODE(os.lstat(ROOT / "scripts/category_b_readiness_doctor.py").st_mode), 0o755)

    def test_stdlib_only_and_umask_only_inside_main(self) -> None:
        local = {"bootstrap", "engine", "scripts", "platforms", "apps", "cloud", "__future__"}
        for rel in ("scripts/category_b_domain_and_store_preflight.py", "scripts/category_b_readiness_doctor.py"):
            tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
            mods = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
            mods |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module and n.level == 0}
            funcs = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
            umask = lambda nodes: [c for n in nodes for c in ast.walk(n) if isinstance(c, ast.Call) and getattr(c.func, "attr", "") == "umask"]  # noqa: E731
            with self.subTest(path=rel):
                self.assertEqual(mods - set(sys.stdlib_module_names) - local, set())
                self.assertEqual((len(umask([funcs["main"]])), umask([n for n in tree.body if n is not funcs["main"]])), (1, []))
        names = {n.name for n in ast.parse((ROOT / "scripts/category_b_domain_and_store_preflight.py").read_text(encoding="utf-8")).body if isinstance(n, ast.FunctionDef)}
        self.assertTrue({"_check_mcpb", "check_plugin_bridge_paths", "run_preflight", "main"} <= names)


if __name__ == "__main__":
    unittest.main()
