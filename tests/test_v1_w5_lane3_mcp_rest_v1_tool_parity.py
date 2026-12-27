#!/opt/homebrew/bin/python3 -I
"""Wave 5 Lane 3: 9-tool v1 stdio and remote MCP parity, the OpenAPI 3.1 `paths` object, Bearer-protected read-only REST routes,
the public discovery routes named by `chatgpt_app_manifest.json`, binder-path confinement and zero `.nomos42_data` residue."""

import base64, io, json, os, re, shutil, stat, subprocess, sys, tempfile, unittest, zipfile  # noqa: E401
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [] if str(ROOT) in sys.path else [str(ROOT)]

from apps.autopilot.binder_organizer import AutopilotOrganizer  # noqa: E402
from engine.integrity_ledger import IMMUTABLE_PROTECTED_PREFIXES, PersistentWormLedgerFIM, is_immutable_protected_path  # noqa: E402
from mcp import nomos_mcp_server as stdio  # noqa: E402
from platforms.agent_ecosystems import mcp_studio_assets as assets  # noqa: E402
from platforms.agent_ecosystems.mcp_jsonrpc_router import dispatch_mcp_jsonrpc  # noqa: E402
from platforms.agent_ecosystems.remote_mcp_apps_server import RemoteMcpAppsGateway, create_remote_mcp_http_server  # noqa: E402
from platforms.agent_ecosystems.rest_openapi_gateway import VERIFY_BINDER_MAX_BODY_BYTES, DualModeOpenApiMcpGateway  # noqa: E402

inferred_anger_or_yelling: bool = False
PY = sys.executable
STDIO_NEW = ("compliahead_verify_binder", "compliahead_brand_sync_check", "compliahead_readiness_status")
REMOTE_NEW = ("verify_compliance_binder", "check_brand_alignment", "get_readiness_summary")
STDIO_9 = ("compliahead_status", "compliahead_scan_content", "compliahead_export_evidence", "compliahead_list_pending_tickets",
           "compliahead_spool_stepup", "compliahead_autopilot_binder", *STDIO_NEW)
REMOTE_9 = ("check_compliance_gaps", "run_compliance_check", "start_compliance_questionnaire", "vet_brand_trademark_ipa",
            "verify_publish_readiness", "compliahead_autopilot_binder", *REMOTE_NEW)
V1_PATHS = ("/v1/health", "/v1/openapi.json", "/v1/compliance-check", "/v1/audit-trail", "/v1/brand-sync", "/v1/readiness-status", "/v1/verify-binder")
TOKEN = "w5-lane3-owner-bearer-token-0123456789"
G_PUB = {"alg": "ES256", "qx": "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", "key_id": "d875db7def232236aec738c6b0bb3e80",
         "qy": "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"}  # the P-256 generator point (private key 1)
AE = "platforms/agent_ecosystems/"
LOC = {"mcp/nomos_mcp_server.py": 380, f"{AE}rest_openapi_gateway.py": 380, f"{AE}remote_mcp_apps_server.py": 355,
       f"{AE}mcp_studio_assets.py": 350, f"{AE}mcp_jsonrpc_router.py": 350, "tests/test_past_work_refactor_track_b.py": 380,
       "tests/test_v1_wave3_lane4_extensions_and_preflight.py": 380, "tests/test_v1_w5_lane3_mcp_rest_v1_tool_parity.py": 380}
OWNED = (*LOC, f"{AE}openapi_gpt_action.yaml", f"{AE}chatgpt_app_manifest.json", f"{AE}claude_connector_manifest.json",
         "tests/test_phase10_compliahead_gui_and_mcp_apps.py", "tests/test_phase15_openai_plugins_and_autopilot_hardening.py")
PLAINTEXT_RE = re.compile(r"\bhttp:/{2}(?!(?:localhost|127\.0\.0\.1|\[::1\])[:/])", re.IGNORECASE)
REPO_STATE_AT_START: object = None


def _repo_data_state() -> tuple | None:
    """(relative path, size, mtime_ns) of every entry under the repository's `.nomos42_data`; None when it is absent."""
    data = ROOT / ".nomos42_data"
    return tuple(sorted((p.relative_to(data).as_posix(), p.lstat().st_size, p.lstat().st_mtime_ns) for p in data.rglob("*"))) if os.path.lexists(data) else None


def setUpModule() -> None:  # noqa: N802 - taken when this module starts, so residue another suite left earlier is not counted
    global REPO_STATE_AT_START
    REPO_STATE_AT_START = _repo_data_state()


def _seed(tmp: str, *rels: str) -> Path:
    ws = Path(tmp).resolve()
    for rel in ("governance/CORE-VALUES-MASTER.md", "governance/AIMS_AND_GDPR_CHARTER.json", "standards/domain_rules.json", *rels):
        (ws / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, ws / rel)
    return ws


def _call(name: str, ws: Path, args: dict | None = None) -> tuple[dict, bool]:
    res = stdio.handle_jsonrpc_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args or {}}}, ws)["result"]
    return json.loads(res["content"][0]["text"]), res["isError"]


def _remote(gw: object, name: str, args: dict | None = None) -> tuple[dict, bool]:
    res = dispatch_mcp_jsonrpc(gw, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": name, "arguments": args or {}}})["result"]
    return json.loads(res["content"][0]["text"]), res["isError"]


def _no_ledger_gateway(ws: Path) -> SimpleNamespace:
    """Router stand-in with no ledger and no gate: any WORM access by a read-only tool raises `AttributeError`."""
    return SimpleNamespace(workspace_root=ws, tokens={}, ledger=None, gate=None)


class _Sock:
    def __init__(self, raw: bytes) -> None:
        self.r, self.w = io.BytesIO(raw), io.BytesIO()

    def makefile(self, mode: str, *_a: object, **_k: object) -> io.BytesIO:
        return self.r if "r" in mode else self.w

    def sendall(self, data: bytes) -> None:
        self.w.write(data)

    def close(self) -> None:
        self.w.flush()


def _http(server: object, method: str, path: str, body: bytes = b"", headers: dict | None = None) -> tuple[int, dict, bytes]:
    hdrs = {"Host": "127.0.0.1:8431", **({"Content-Length": str(len(body)), "Content-Type": "application/json"} if body else {}), **(headers or {})}
    sock = _Sock((f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n").encode() + body)
    server.RequestHandlerClass(sock, ("127.0.0.1", 50431), server)  # type: ignore[attr-defined]
    head, _, payload = sock.w.getvalue().partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1").splitlines()
    return int(lines[0].split()[1]), {k.strip().lower(): v.strip() for k, _, v in (ln.partition(":") for ln in lines[1:])}, payload


def _binder_entries(zip_bytes: bytes) -> dict:
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        return {"entries": {i.filename: base64.b64encode(zf.read(i)).decode("ascii") for i in zf.infolist() if not i.is_dir()}}


class TestOwnedScope(unittest.TestCase):
    def test_owned_files_are_regular_unprotected_within_caps_and_clean(self) -> None:
        self.assertEqual(len(OWNED), 13)
        for rel in OWNED:
            with self.subTest(path=rel):
                path = ROOT / rel
                self.assertIs(is_immutable_protected_path(rel, IMMUTABLE_PROTECTED_PREFIXES), False)
                self.assertTrue(path.is_file() and not path.is_symlink() and os.lstat(path).st_nlink == 1)
                text = path.read_text(encoding="utf-8")
                self.assertLessEqual(len(text.splitlines()), LOC.get(rel, 10_000))
                self.assertIsNone(PLAINTEXT_RE.search(text))
                if rel.endswith(".py"):
                    self.assertIn("inferred_anger_or_yelling: bool = False", text)
        if sys.platform != "win32": self.assertEqual(stat.S_IMODE(os.stat(ROOT / "mcp/nomos_mcp_server.py").st_mode), 0o755)
        remote = (ROOT / AE / "remote_mcp_apps_server.py").read_text(encoding="utf-8") + "\n" + (ROOT / AE / "mcp_oauth_http.py").read_text(encoding="utf-8")
        for needle in ("COMPLIAHEAD_MCP_BEARER_TOKEN", "NOMOS_MCP_BEARER_TOKEN", "COMPLIAHEAD_ANDROID_CERT_SHA256",
                       "NOMOS_ANDROID_SHA256_CERT_FINGERPRINTS", "/.well-known/apple-app-site-association", '"/verify/*"'):
            self.assertIn(needle, remote)


class TestNineToolSurfaces(unittest.TestCase):
    def test_stdio_and_remote_advertise_nine_tools_with_v1_annotations(self) -> None:
        stdio_tools = stdio.handle_jsonrpc_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]
        remote_tools = assets.get_mcp_apps_tools_spec("ui://compliahead/compliance-studio")
        self.assertEqual(tuple(t["name"] for t in stdio_tools), STDIO_9)
        self.assertEqual(tuple(t["name"] for t in remote_tools), REMOTE_9)
        by_name = {t["name"]: t for t in (*stdio_tools, *remote_tools)}
        for name in ("compliahead_status", "compliahead_scan_content"):  # both build the WORM ledger, which creates `.nomos42_data`
            self.assertIs(by_name[name]["annotations"]["readOnlyHint"], False)
        for name in (*STDIO_NEW, *REMOTE_NEW):
            ann = by_name[name]["annotations"]
            self.assertEqual((ann["readOnlyHint"], ann["destructiveHint"], ann["openWorldHint"]), (True, False, False), name)
        self.assertEqual(by_name["run_compliance_check"]["inputSchema"]["properties"]["tool_name"],
                         {"type": "string", "maxLength": 128, "description": "Optional originating tool identifier"})

    def test_manifests_list_the_nine_remote_tools_and_keep_brand_locked_fields(self) -> None:
        for rel in ("chatgpt_app_manifest.json", "claude_connector_manifest.json"):
            with self.subTest(manifest=rel):
                doc = json.loads((ROOT / AE / rel).read_text(encoding="utf-8"))
                self.assertEqual([(t["name"], t["description"], t["readOnlyHint"]) for t in doc["tools"]], [(t["name"], t["description"], t[
                    "annotations"]["readOnlyHint"]) for t in assets.get_mcp_apps_tools_spec("ui://compliahead/compliance-studio")])
                self.assertIn("CompliAhead", doc.get("name_for_human", doc.get("name", "")))
                self.assertEqual(doc["mcp_endpoint"], "https://compliahead.org/mcp")
        chatgpt = json.loads((ROOT / AE / "chatgpt_app_manifest.json").read_text(encoding="utf-8"))
        self.assertEqual((chatgpt["logo_url"], chatgpt["legal_info_url"], chatgpt["api"]["url"]), tuple(
            f"https://compliahead.org{p}" for p in ("/assets/logo.png", "/legal/privacy", "/v1/openapi.json")))
        for name in REMOTE_9:
            self.assertIn(name, chatgpt["description_for_model"])
        proc = subprocess.run([PY, "-I", str(ROOT / "bootstrap/brand_sync.py"), "--check"], capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout[-800:])

    def test_read_only_tools_create_no_data_dir_in_process_and_over_stdio(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = _seed(tmp, "platforms/mcp_registry/server.json")  # a one-entry lock tells this workspace apart from the repository
            (ws / "governance/REQUIREMENTS_LOCK.json").write_text(json.dumps({"requirements": [{"id": "W5-L3-ONLY"}]}), encoding="utf-8")
            (ws / "governance/fim_authority_pub.json").write_text(json.dumps(G_PUB), encoding="utf-8")
            ready, ready_err = _call("compliahead_readiness_status", ws)
            self.assertEqual((ready["ok"], ready["requirements_count"], ready["mcp_registry_name"], ready["conformity"], ready_err),
                             (True, 1, "org.compliahead/compliahead", "NOT CLAIMED", False))
            self.assertEqual((ready["authority_key_enrolled"], ready["authority_pub_published"]), (False, True))  # a published copy pins nothing
            brand, _ = _call("compliahead_brand_sync_check", ws)
            self.assertEqual(set(brand), {"aligned", "checked_count", "extended_checked_count", "mismatches"})
            self.assertEqual((brand["aligned"], brand["checked_count"], brand["mismatches"]), (True, 21, []))
            self.assertTrue(_call("compliahead_verify_binder", ws, {"binder_path": "missing.json"})[1])
            tools = stdio.handle_jsonrpc_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]
            read_only = [t["name"] for t in tools if t["annotations"]["readOnlyHint"]]
            self.assertEqual(read_only, ["compliahead_list_pending_tickets", *STDIO_NEW])
            for name in read_only:
                _call(name, ws)
            reqs = [{"jsonrpc": "2.0", "id": i + 1, "method": "tools/call", "params": {"name": n, "arguments": {}}} for i, n in enumerate(STDIO_NEW)]
            proc = subprocess.run([PY, "-I", str(ROOT / "mcp/compliahead_mcp_server.py")], input="".join(json.dumps(r) + "\n" for r in reqs),
                                  capture_output=True, text=True, timeout=120, cwd=tmp, check=False,
                                  env={**os.environ, "COMPLIAHEAD_WORKSPACE_ROOT": str(ws), "COMPLIAHEAD_ROOT": ""})
            self.assertEqual(proc.returncode, 0, proc.stderr[-800:])
            outs = {r["id"]: json.loads(r["result"]["content"][0]["text"]) for r in map(json.loads, proc.stdout.splitlines())}
            self.assertEqual((sorted(outs), outs[2]["aligned"], outs[3]["requirements_count"]), ([1, 2, 3], True, 1))  # it read `ws`
            self.assertFalse((ws / ".nomos42_data").exists())
            (ws / "d/governance/REQUIREMENTS_LOCK.json").mkdir(parents=True)  # a directory where the lock file belongs
            empty, _ = _call("compliahead_readiness_status", ws / "d")
            self.assertEqual((empty["ok"], empty["requirements_count"], empty["invalid_files"], empty["missing_files"]),
                             (False, 0, ["governance/REQUIREMENTS_LOCK.json"], ["platforms/mcp_registry/server.json"]))
            _call("compliahead_status", ws)  # control: the residue check above can fail
            self.assertTrue((ws / ".nomos42_data").is_dir())

    def test_remote_read_only_tools_match_their_stdio_aliases_without_a_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = _seed(tmp, "governance/REQUIREMENTS_LOCK.json", "platforms/mcp_registry/server.json")
            gw = _no_ledger_gateway(ws)
            for remote_name, stdio_name in zip(REMOTE_NEW[1:], STDIO_NEW[1:]):
                with self.subTest(tool=remote_name):
                    self.assertEqual(_remote(gw, remote_name), _remote(gw, stdio_name))
                    self.assertEqual(_remote(gw, remote_name), _call(stdio_name, ws))
            for name in ("verify_compliance_binder", "compliahead_verify_binder"):
                refused, is_err = _remote(gw, name, {"binder_path": "../outside.json"})
                self.assertEqual((refused["ok"], refused["errors"], is_err), (False, ["PATH_TRAVERSAL_REJECTED"], True))
            self.assertFalse((ws / ".nomos42_data").exists())


class TestBinderVerification(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._src, cls._aud = tempfile.TemporaryDirectory(), tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._src.cleanup)
        cls.addClassCleanup(cls._aud.cleanup)
        src = Path(cls._src.name)
        (src / "README.md").write_text("# lane 3\n", encoding="utf-8")
        PersistentWormLedgerFIM(src).create_checkpoint()
        org = AutopilotOrganizer(src)
        org.build_full_audit_binder()
        cls.binder = _binder_entries(org.build_auditor_pack_zip_bytes())
        cls.auditor = Path(cls._aud.name).resolve()

    def _verify(self, args: dict) -> tuple[dict, bool]:
        return _call("compliahead_verify_binder", self.auditor, args)

    def test_binder_json_and_binder_path_verify_on_an_empty_auditor_dir(self) -> None:
        (self.auditor / "binder.json").write_text(json.dumps(self.binder), encoding="utf-8")
        for args in ({"binder_json": self.binder}, {"binder_path": "binder.json"}, {"binder_path": str(self.auditor / "binder.json")}):
            with self.subTest(args=sorted(args)):
                out, is_err = self._verify(args)
                self.assertEqual((out["ok"], out["verified"], out["errors"], out["conformity"], is_err), (True, True, [], "NOT CLAIMED", False))
                self.assertIs(out["report"]["conformity_claimed"], False)
                self.assertEqual((out["authenticated"], out["pinned_key_source"], out["warnings"]), (False, None, ["ORIGIN_NOT_AUTHENTICATED:UNSIGNED"]))
        self.assertEqual(_remote(_no_ledger_gateway(self.auditor), "verify_compliance_binder", {"binder_json": self.binder}),
                         self._verify({"binder_json": self.binder}))
        self.assertFalse((self.auditor / ".nomos42_data").exists())

    def test_tampered_entry_and_wrong_pinned_key_are_not_verified(self) -> None:
        name = next(n for n in self.binder["entries"] if n.startswith("audit_binder/03_"))
        raw = bytearray(base64.b64decode(self.binder["entries"][name]))
        raw[0] ^= 0x01
        tampered = {"entries": {**self.binder["entries"], name: base64.b64encode(bytes(raw)).decode("ascii")}}
        out, _ = self._verify({"binder_json": tampered})
        self.assertEqual((out["ok"], out["verified"]), (True, False))
        self.assertEqual(("DIGESTS_OK_FALSE" in out["errors"], out["warnings"]), (True, []))
        pinned, _ = self._verify({"binder_json": self.binder, "expected_key_id": "0" * 32})
        self.assertEqual((pinned["verified"], pinned["pinned_key_source"], pinned["report"]["manifest_signature"]["reason"]),
                         (False, "expected_key_id", "SIGNATURE_REQUIRED_BY_PINNED_KEY_BUT_ABSENT"))
        self.assertIn("MANIFEST_SIGNATURE:SIGNATURE_REQUIRED_BY_PINNED_KEY_BUT_ABSENT", pinned["errors"])

    def test_paths_outside_symlinked_hardlinked_non_json_and_oversize_are_refused(self) -> None:
        aud = self.auditor
        with tempfile.TemporaryDirectory() as outside:
            (Path(outside) / "b.json").write_text(json.dumps(self.binder), encoding="utf-8")
            (aud / "real").mkdir(exist_ok=True)
            (aud / "real" / "b.json").write_text(json.dumps(self.binder), encoding="utf-8")
            (aud / "link.json").unlink(missing_ok=True)
            os.symlink(aud / "real" / "b.json", aud / "link.json")  # temp auditor dir, never the repository
            if not (aud / "linkdir").exists():
                os.symlink(aud / "real", aud / "linkdir")
            if not (aud / "hard.json").exists():
                os.link(aud / "real" / "b.json", aud / "hard.json")
            (aud / "b.txt").write_text("{}", encoding="utf-8")
            with open(aud / "big.json", "wb") as fh:
                fh.truncate(assets.MAX_BINDER_FILE_BYTES + 1)
            (aud / "dir.json").mkdir(exist_ok=True)
            (aud / "int.json").write_text('{"entries": ' + "1" * 5000 + "}", encoding="utf-8")  # past the int-digit limit
            cases = {
                "../b.json": "PATH_TRAVERSAL_REJECTED", f"{outside}/b.json": "PATH_ESCAPES_WORKSPACE", "link.json": "PATH_SYMLINK_REJECTED",
                "linkdir/b.json": "PATH_SYMLINK_REJECTED", "hard.json": "PATH_NOT_SINGLE_LINK_REGULAR_FILE", "b.txt": "PATH_NOT_JSON",
                "big.json": "FILE_EXCEEDS_SIZE_LIMIT", "nope.json": "PATH_NOT_FOUND", "a\x00.json": "PATH_INVALID", "real": "PATH_NOT_JSON",
                "dir.json": "PATH_NOT_SINGLE_LINK_REGULAR_FILE", "real/b.json/x.json": "PATH_COMPONENT_NOT_A_DIRECTORY", "\ud800.json": "PATH_INVALID",
                "int.json": "JSON_UNPARSEABLE",
            }
            open_fds = len(os.listdir("/dev/fd")) if os.path.isdir("/dev/fd") else None
            for path, code in cases.items():
                with self.subTest(path=path):
                    out, is_err = self._verify({"binder_path": path})
                    self.assertEqual((out["ok"], out["verified"], out["errors"], is_err), (False, False, [code], True))
            if open_fds is not None: self.assertEqual(len(os.listdir("/dev/fd")), open_fds)  # a refused directory or file descriptor is closed, not leaked
            for path in ("../b.json", "link.json"):
                self.assertEqual(self._verify({"binder_json": self.binder, "authority_pub_path": path})[0]["ok"], False)
        bad_args = {
            "EXACTLY_ONE_OF_BINDER_PATH_OR_BINDER_JSON_REQUIRED": [{}, {"binder_path": "binder.json", "binder_json": self.binder}],
            "EXPECTED_KEY_ID_MUST_BE_32_LOWERCASE_HEX": [{"binder_json": self.binder, "expected_key_id": "ABC"}],
            "BINDER_JSON_ENTRIES_OBJECT_REQUIRED": [{"binder_json": {}}, {"binder_json": {"entries": []}}],
            "BINDER_JSON_ENTRY_NAME_REJECTED": [{"binder_json": {"entries": {n: "e30="}}} for n in ("../x", "/abs", "a\\b", "a\x00b", "d/", "\ud800")],
            "BINDER_JSON_ENTRY_BASE64_INVALID": [{"binder_json": {"entries": {"MANIFEST_SHA256.json": "not base64!"}}}],
            "BINDER_JSON_ENTRY_MUST_BE_BASE64_STRING": [{"binder_json": {"entries": {"MANIFEST_SHA256.json": 7}}}],
            "BINDER_JSON_TOO_MANY_ENTRIES": [{"binder_json": {"entries": {f"f{i}": "" for i in range(65)}}}],
        }
        for code, arg_list in bad_args.items():
            for args in arg_list:
                with self.subTest(code=code):
                    self.assertEqual(self._verify(args)[0]["errors"], [code])
        self.assertFalse((aud / ".nomos42_data").exists())


class TestRestGatewayV1Routes(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ws = _seed(tmp.name, "governance/REQUIREMENTS_LOCK.json", "platforms/mcp_registry/server.json")
        self.gw = DualModeOpenApiMcpGateway(self.ws, bearer_token=TOKEN)

    def _rest(self, method: str, route: str, body: bytes = b"", auth: str = f"Bearer {TOKEN}", ctype: str = "application/json") -> tuple[int, dict]:
        return self.gw.dispatch_rest_request(method, route, auth_header=auth, body_bytes=body, content_type=ctype)

    def test_openapi_paths_object_and_public_health(self) -> None:
        code, spec = self._rest("GET", "/v1/openapi.json", auth="")
        self.assertEqual((code, spec["openapi"], type(spec["paths"]).__name__), (200, "3.1.0", "dict"))
        for route in V1_PATHS:
            for method, op in spec["paths"][route].items():
                self.assertIn(method, ("get", "post"))
                self.assertEqual(set(op) - {"requestBody", "x-openai-isConsequential"}, {"operationId", "summary", "security", "responses"})
                self.assertEqual("requestBody" in op, method == "post")  # the JSON document ChatGPT imports must carry the bodies
        self.assertEqual(spec["components"]["securitySchemes"]["BearerAuth"], {"type": "http", "scheme": "bearer"})
        self.assertEqual(self._rest("GET", "/v1/health", auth="")[1]["status"], "OK")

    def test_bearer_is_required_on_every_protected_v1_route(self) -> None:
        body = json.dumps({"binder_path": "missing.json"}).encode()
        routes = (("GET", "/v1/brand-sync", b""), ("GET", "/v1/readiness-status", b""), ("POST", "/v1/verify-binder", body),
                  ("GET", "/v1/audit-trail", b""), ("POST", "/v1/compliance-check", json.dumps({"content_text": "Release notes."}).encode()))
        for method, route, payload in routes:
            with self.subTest(route=route):
                for auth in ("", f"Bearer {TOKEN}x", f"bearer {TOKEN}", TOKEN, "Bearer "):
                    self.assertEqual(self._rest(method, route, payload, auth=auth)[0], 401)
                self.assertEqual(self._rest(method, route, payload)[0], 400 if route == "/v1/verify-binder" else 200)
        self.assertEqual(self._rest("GET", "/v1/brand-sync")[1]["aligned"], True)
        ready = self._rest("GET", "/v1/readiness-status")[1]
        self.assertEqual((ready["ok"], ready["conformity"]), (True, "NOT CLAIMED"))
        trail = self._rest("GET", "/v1/audit-trail")[1]
        self.assertEqual((trail["worm_chain"]["status"], trail["worm_chain"]["reason"], trail["chain_tip_hash"]), ("UNKNOWN", "EMPTY_LEDGER", ""))
        self.gw.ledger.create_checkpoint()  # temp workspace ledger
        trail = self._rest("GET", "/v1/audit-trail")[1]
        self.assertEqual((trail["worm_chain"]["status"], trail["worm_chain"]["checkpoints"], len(trail["chain_tip_hash"])), ("INTACT", 1, 64))

    def test_verify_binder_body_cap_content_type_and_field_allowlist(self) -> None:
        self.assertEqual(self._rest("POST", "/v1/verify-binder", b" " * (VERIFY_BINDER_MAX_BODY_BYTES + 1))[0], 413)
        self.assertEqual(self._rest("POST", "/v1/verify-binder", b"{}", ctype="text/plain")[0], 415)
        self.assertEqual(self._rest("POST", "/v1/verify-binder", b"{not json")[0], 400)
        self.assertEqual(self._rest("POST", "/v1/verify-binder", b'{"binder_path": "x.json", "extra": 1}')[1]["error"], "JSON_OBJECT_WITH_BINDER_FIELDS_ONLY_REQUIRED")
        code, out = self._rest("POST", "/v1/verify-binder", b'{"binder_path": "../etc.json"}', ctype="application/json; charset=utf-8")
        self.assertEqual((code, out["errors"]), (400, ["PATH_TRAVERSAL_REJECTED"]))
        srv = self.gw.create_loopback_http_server(port=0, bind_and_activate=False)
        self.addCleanup(srv.server_close)
        hdr = {"Authorization": f"Bearer {TOKEN}"}
        self.assertEqual(_http(srv, "POST", "/v1/verify-binder", b" " * (VERIFY_BINDER_MAX_BODY_BYTES + 1), hdr)[0], 413)
        mid = json.dumps({"binder_json": {"entries": {"MANIFEST_SHA256.json": "e30=", "pad.bin": "A" * 400_000}}}).encode()
        code, _, raw = _http(srv, "POST", "/v1/verify-binder", mid, hdr)  # above the 256 KiB default cap, within the 1 MiB route cap
        self.assertEqual((code, json.loads(raw)["ok"], json.loads(raw)["verified"]), (200, True, False))
        self.assertEqual(_http(srv, "POST", "/v1/scan", mid, hdr)[0], 413)
        self.assertEqual(_http(srv, "GET", "/v1/brand-sync")[0], 401)


class TestRemoteDiscoveryRoutes(unittest.TestCase):
    def test_openapi_logo_and_privacy_are_public_while_mcp_stays_protected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gw = RemoteMcpAppsGateway(workspace_root=_seed(tmp), require_auth=True, master_token=TOKEN, apple_team_id="ABCDE12345")
            srv = create_remote_mcp_http_server(gateway=gw, bind_and_activate=False)
            try:
                code, hdrs, raw = _http(srv, "GET", "/v1/openapi.json")
                self.assertEqual((code, hdrs["content-type"], json.loads(raw), hdrs["x-content-type-options"]),
                                 (200, "application/json", assets.build_openapi_v1_spec(), "nosniff"))
                self.assertTrue(set(V1_PATHS) <= set(json.loads(raw)["paths"]))
                code, hdrs, png = _http(srv, "GET", "/assets/logo.png")
                self.assertEqual((code, hdrs["content-type"], png[:8], png[16:24]), (200, "image/png", b"\x89PNG\r\n\x1a\n", (64).to_bytes(4, "big") * 2))
                self.assertEqual(png, _http(srv, "GET", "/assets/logo.png")[2])
                code, hdrs, text = _http(srv, "GET", "/legal/privacy")
                self.assertEqual((code, hdrs["content-type"], hdrs["x-content-type-options"]), (200, "text/plain; charset=utf-8", "nosniff"))
                self.assertIn(b"Conformity: NOT CLAIMED", text)
                self.assertIn(b"no telemetry", text)
                self.assertEqual(_http(srv, "GET", "/mcp")[0], 401)
                self.assertEqual(_http(srv, "GET", "/v1/brand-sync")[0], 404)  # Bearer REST routes live on the loopback gateway only
                code, _, aasa = _http(srv, "GET", "/.well-known/apple-app-site-association")
                self.assertEqual((code, json.loads(aasa)["webcredentials"]["apps"]), (200, ["ABCDE12345.org.compliahead.mobile"]))
            finally:
                srv.server_close()


class TestZzRepositoryResidue(unittest.TestCase):
    def test_suite_left_no_nomos42_data_in_the_repository(self) -> None:
        self.assertEqual(_repo_data_state(), REPO_STATE_AT_START)


if __name__ == "__main__":
    unittest.main()
