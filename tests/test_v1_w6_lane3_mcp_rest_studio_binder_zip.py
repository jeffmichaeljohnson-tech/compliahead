#!/opt/homebrew/bin/python3 -I
"""Wave 6 Lane 3: `.zip` auditor packs and `authority_pub` across MCP stdio, REST `/api/v1/verify_binder` and the Studio
auditor routes; the installed-package workspace guard (no `site-packages/.nomos42_data`); `23.16.2` OSCAL metadata; the
offline readiness doctor and single-file verifier routes. Each accepted case is paired with a refused or failing case."""

import base64, io, json, os, shutil, subprocess, sys, tempfile, unittest, zipfile  # noqa: E401
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [] if str(ROOT) in sys.path else [str(ROOT)]

from apps.autopilot.binder_organizer import AutopilotOrganizer  # noqa: E402
from apps.command_center.server import CommandCenterStudio  # noqa: E402
from bootstrap.authority_signer import generate_private_pem, public_point_from_pem, sign_with_pem  # noqa: E402
from engine.exporters import EvidenceExporter  # noqa: E402
from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
from engine.p256_verify import p256_key_id  # noqa: E402
from mcp import nomos_mcp_server as stdio  # noqa: E402
from platforms.agent_ecosystems import mcp_binder_io as bio  # noqa: E402
from platforms.agent_ecosystems.mcp_jsonrpc_router import dispatch_mcp_jsonrpc  # noqa: E402
from platforms.agent_ecosystems.mcp_studio_assets import BINDER_ZIP_INPUT_SCHEMA, build_openapi_v1_spec, brand_alignment_summary  # noqa: E402
from platforms.agent_ecosystems.rest_openapi_gateway import DEFAULT_MAX_BODY_BYTES, VERIFY_BINDER_MAX_BODY_BYTES, DualModeOpenApiMcpGateway  # noqa: E402
from readiness import clean_room_smoke as crs  # noqa: E402
from scripts.build_release_distributions import build_pep427_wheel  # noqa: E402

inferred_anger_or_yelling: bool = False
PY = sys.executable
TOKEN = "w6-lane3-bearer-0123456789abcdef"
AE = "platforms/agent_ecosystems/"
LOC = {f"{AE}mcp_binder_io.py": 240, f"{AE}mcp_studio_assets.py": 350, f"{AE}rest_openapi_gateway.py": 380, "mcp/nomos_mcp_server.py": 380,
       "apps/command_center/auditor_surface_helpers.py": 220, "apps/command_center/surface_routes.py": 350,
       "tests/test_v1_w6_lane3_mcp_rest_studio_binder_zip.py": 380, f"{AE}openapi_gpt_action.yaml": 10_000}
STUDIO_HDR = {"Host": "localhost:8432"}
SEED = ("governance/CORE-VALUES-MASTER.md", "governance/AIMS_AND_GDPR_CHARTER.json", "standards/domain_rules.json")
REPO_STATE: object = None


def _repo_data_state() -> tuple | None:
    data = ROOT / ".nomos42_data"
    return tuple(sorted((p.relative_to(data).as_posix(), p.lstat().st_size, p.lstat().st_mtime_ns) for p in data.rglob("*"))) if os.path.lexists(data) else None


def setUpModule() -> None:  # noqa: N802
    globals()["REPO_STATE"] = _repo_data_state()


def _seed(ws: Path) -> Path:
    for rel in SEED:
        (ws / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, ws / rel)
    return ws


def _keypair(ws: Path) -> tuple[bytes, dict[str, str]]:
    qx, qy = public_point_from_pem(ws, pem := generate_private_pem(ws))
    return pem, {"alg": "ES256", "qx": qx, "qy": qy, "key_id": p256_key_id(qx, qy), "store": "external"}


def _tamper(zip_bytes: bytes) -> bytes:
    """Flip one byte of the ISO deliverable and rewrite the archive (digest mismatch, not a ZIP parse error)."""
    src, buf = zipfile.ZipFile(io.BytesIO(zip_bytes)), io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as out:
        for info in src.infolist():
            data = bytearray(src.read(info))
            if info.filename.startswith("audit_binder/03_"):
                data[0] ^= 0x01
            out.writestr(zipfile.ZipInfo(info.filename, date_time=(1980, 1, 1, 0, 0, 0)), bytes(data))
    return buf.getvalue()


def _call(name: str, ws: Path | None, args: dict | None = None) -> tuple[dict, bool]:
    res = stdio.handle_jsonrpc_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args or {}}}, ws)["result"]
    return json.loads(res["content"][0]["text"]), res["isError"]


class _Sock:
    def __init__(self, raw: bytes) -> None:
        self.r, self.w = io.BytesIO(raw), io.BytesIO()
        self.sendall, self.close = self.w.write, self.w.flush

    def makefile(self, mode: str, *_a: object, **_k: object) -> io.BytesIO:
        return self.r if "r" in mode else self.w


def _http(server: object, method: str, path: str, body: bytes = b"") -> tuple[int, bytes]:
    hdrs = {"Host": "127.0.0.1:8431", "Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json", "Content-Length": str(len(body))}
    sock = _Sock((f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n").encode() + body)
    server.RequestHandlerClass(sock, ("127.0.0.1", 50431), server)  # type: ignore[attr-defined]
    head, _, payload = sock.w.getvalue().partition(b"\r\n\r\n")
    return int(head.split(b" ", 2)[1]), payload


class TestOwnedScope(unittest.TestCase):
    def test_owned_files_are_regular_within_caps_and_carry_the_flag(self) -> None:
        for rel, cap in LOC.items():
            with self.subTest(path=rel):
                path = ROOT / rel
                self.assertTrue(path.is_file() and not path.is_symlink() and os.lstat(path).st_nlink == 1)
                text = path.read_text(encoding="utf-8")
                self.assertLessEqual(len(text.splitlines()), cap)
                if rel.endswith(".py"):
                    self.assertIn("inferred_anger_or_yelling: bool = False", text)
        names = [t["name"] for t in stdio.MCP_TOOLS_SPEC]
        self.assertEqual((len(names), names[6]), (9, "compliahead_verify_binder"))
        props = stdio.MCP_TOOLS_SPEC[6]["inputSchema"]["properties"]
        self.assertTrue({"binder_path", "binder_json", "binder_zip_b64", "authority_pub", "authority_pub_path", "expected_key_id"} <= set(props))
        rest = build_openapi_v1_spec()["components"]["schemas"]["VerifyBinderRequest"]["properties"]
        self.assertEqual(rest, props)  # stdio and REST describe one request shape
        yaml_text = (ROOT / AE / "openapi_gpt_action.yaml").read_text(encoding="utf-8")
        for field in ("binder_zip_b64:", "authority_pub:", "4 MiB for /v1/verify-binder", f"maxLength: {bio.MAX_BINDER_ZIP_B64_CHARS}\n"):
            self.assertIn(field, yaml_text)
        self.assertEqual((BINDER_ZIP_INPUT_SCHEMA["properties"]["binder_zip_b64"]["maxLength"], VERIFY_BINDER_MAX_BODY_BYTES), (4 * 1024 * 1024,) * 2)


class _Packs(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        src = cls.src = _seed(Path(cls.enterClassContext(tempfile.TemporaryDirectory())).resolve())
        (src / "README.md").write_text("# w6 lane 3\n", encoding="utf-8")
        PersistentWormLedgerFIM(src).create_checkpoint()
        (org := AutopilotOrganizer(src)).build_full_audit_binder()
        (pem, cls.pub), (_, cls.other) = _keypair(src), _keypair(src)
        cls.unsigned = org.build_auditor_pack_zip_bytes()
        cls.signed = org.build_auditor_pack_zip_bytes(authority_signer=(cls.pub, lambda m: sign_with_pem(src, pem, m)))
        with zipfile.ZipFile(io.BytesIO(cls.unsigned)) as zf:  # the unsigned pack as a binder JSON document
            cls.doc = {"entries": {i.filename: cls.b64(zf.read(i)) for i in zf.infolist() if not i.is_dir()}}
        cls.aud = Path(cls.enterClassContext(tempfile.TemporaryDirectory())).resolve()
        (cls.aud / "pack.zip").write_bytes(cls.unsigned)
        (cls.aud / "signed.zip").write_bytes(cls.signed)

    @staticmethod
    def b64(raw: bytes) -> str:
        return base64.b64encode(raw).decode("ascii")


class TestMcpStdioZipPacks(_Packs):
    def _v(self, args: dict) -> tuple[dict, bool]:
        return _call("compliahead_verify_binder", self.aud, args)

    def test_zip_path_b64_and_pinned_authority_pub_verify(self) -> None:
        for args in ({"binder_path": "pack.zip"}, {"binder_path": str(self.aud / "pack.zip")}, {"binder_zip_b64": self.b64(self.unsigned)}):
            with self.subTest(args=sorted(args)):
                out, err = self._v(args)
                self.assertEqual((out["ok"], out["verified"], out["authenticated"], out["conformity"], err), (True, True, False, "NOT CLAIMED", False))
                self.assertEqual(out["warnings"], ["ORIGIN_NOT_AUTHENTICATED:UNSIGNED"])
        for pub in (self.pub, json.dumps(self.pub)):  # object and JSON text
            out, err = self._v({"binder_path": "signed.zip", "authority_pub": pub, "expected_key_id": self.pub["key_id"]})
            self.assertEqual((out["verified"], out["authenticated"], out["pinned_key_source"], out["errors"], err), (True, True, "authority_pub", [], False))
        self.assertIs(out["report"]["conformity_claimed"], False)
        self.assertFalse((self.aud / ".nomos42_data").exists())

    def test_wrong_key_unsigned_under_pin_tampered_and_malformed_inputs_fail(self) -> None:
        wrong, _ = self._v({"binder_zip_b64": self.b64(self.signed), "authority_pub": self.other})
        self.assertEqual((wrong["ok"], wrong["verified"], wrong["authenticated"]), (True, False, False))
        self.assertIs(wrong["report"]["manifest_signature"]["signer_matches_pinned_key"], False)
        unsigned, _ = self._v({"binder_path": "pack.zip", "authority_pub": self.pub})
        self.assertIn("MANIFEST_SIGNATURE:SIGNATURE_REQUIRED_BY_PINNED_KEY_BUT_ABSENT", unsigned["errors"])
        tampered, _ = self._v({"binder_zip_b64": self.b64(_tamper(self.signed)), "authority_pub": self.pub})
        self.assertEqual((tampered["verified"], "DIGESTS_OK_FALSE" in tampered["errors"]), (False, True))
        cases = {"AUTHORITY_PUB_INVALID": [{"binder_path": "pack.zip", "authority_pub": v} for v in (dict(self.pub, key_id="0" * 32), "{not json", "[1]", 7, {"alg": "ES256"})],
                 "AUTHORITY_PUB_KEY_ID_MISMATCH": [{"binder_path": "pack.zip", "authority_pub": self.pub, "expected_key_id": "f" * 32}],
                 "AT_MOST_ONE_OF_AUTHORITY_PUB_OR_AUTHORITY_PUB_PATH": [{"binder_path": "pack.zip", "authority_pub": self.pub, "authority_pub_path": "k.json"}],
                 "BINDER_ZIP_B64_INVALID": [{"binder_zip_b64": "not base64!"}, {"binder_zip_b64": "QUJD\n"}],
                 "BINDER_ZIP_B64_SIZE_LIMIT_EXCEEDED": [{"binder_zip_b64": "A" * (bio.MAX_BINDER_ZIP_B64_CHARS + 4)}],
                 "BINDER_ZIP_B64_MUST_BE_NON_EMPTY_STRING": [{"binder_zip_b64": 12}],
                 "EXACTLY_ONE_OF_BINDER_PATH_OR_BINDER_JSON_REQUIRED": [{}, {"binder_path": "pack.zip", "binder_zip_b64": self.b64(self.unsigned)}],
                 "JSON_UNPARSEABLE": [{"binder_json": "{bad"}]}
        for code, arg_list in cases.items():
            for args in arg_list:
                with self.subTest(code=code):
                    out, err = self._v(args)
                    self.assertEqual((out["ok"], out["verified"], out["errors"], err), (False, False, [code], True))
        self.assertTrue(self._v({"binder_zip_b64": self.b64(b"PK not a zip")})[0]["errors"][0].startswith("ZIP_UNREADABLE:"))

    def test_symlink_traversal_hardlink_and_suffix_paths_are_refused(self) -> None:
        aud = self.aud
        with tempfile.TemporaryDirectory() as outside:
            for copy in (Path(outside) / "o.zip", aud / "h_src.zip", aud / "p.txt"):  # never link `pack.zip` itself: its link count would change
                copy.write_bytes(self.unsigned)
            os.symlink(aud / "pack.zip", aud / "link.zip")
            os.link(aud / "h_src.zip", aud / "hard.zip")
            for name in ("link.zip", "hard.zip", "h_src.zip"):
                self.addCleanup(os.unlink, aud / name)
            cases = {"../pack.zip": "PATH_TRAVERSAL_REJECTED", f"{outside}/o.zip": "PATH_ESCAPES_WORKSPACE", "link.zip": "PATH_SYMLINK_REJECTED",
                     "hard.zip": "PATH_NOT_SINGLE_LINK_REGULAR_FILE", "p.txt": "PATH_NOT_JSON", "none.zip": "PATH_NOT_FOUND"}
            for path, code in cases.items():
                with self.subTest(path=path):
                    out, err = self._v({"binder_path": path})
                    self.assertEqual((out["ok"], out["errors"], err), (False, [code], True))
            for ok_path in ("pack.zip", "pack.zip/"):  # control: the link target by its own name; a trailing slash keeps the .zip suffix
                self.assertEqual(self._v({"binder_path": ok_path})[0]["verified"], True, ok_path)

    def test_remote_surface_accepts_only_its_advertised_fields(self) -> None:
        def remote(args: dict) -> dict:  # the router reads only `workspace_root` and `tokens` for this tool
            req = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "verify_compliance_binder", "arguments": args}}
            return json.loads(dispatch_mcp_jsonrpc(SimpleNamespace(workspace_root=self.aud, tokens={}), req)["result"]["content"][0]["text"])
        for args, code in (({"binder_zip_b64": self.b64(self.unsigned)}, "FIELD_NOT_SUPPORTED_ON_THIS_SURFACE:binder_zip_b64"),
                           ({"binder_path": "pack.zip"}, "PATH_NOT_JSON"), ({"binder_json": "{}"}, "BINDER_JSON_ENTRIES_OBJECT_REQUIRED"),
                           ({"binder_path": "x.json", "authority_pub": self.pub}, "FIELD_NOT_SUPPORTED_ON_THIS_SURFACE:authority_pub")):
            with self.subTest(code=code):
                self.assertEqual(((out := remote(args))["ok"], out["errors"]), (False, [code]))
        self.assertEqual(remote({"binder_json": self.doc})["verified"], True)  # control: the advertised object form still verifies
        self.assertEqual(self._v({"binder_zip_b64": self.b64(self.unsigned)})[0]["verified"], True)  # and stdio keeps the .zip inputs

    def test_unresolvable_workspace_is_an_error_not_a_site_packages_fallback(self) -> None:
        self.addCleanup(os.umask, os.umask(0o077))  # `main()` sets 0o077; the runner's mask is restored afterwards
        self.enterContext(mock.patch.object(stdio, "package_root_is_installed", return_value=True))
        self.enterContext(mock.patch.dict(os.environ, dict.fromkeys(("COMPLIAHEAD_ROOT", "COMPLIAHEAD_WORKSPACE_ROOT", "NOMOS_WORKSPACE_ROOT"), "")))
        req = {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "compliahead_verify_binder", "arguments": {"binder_path": "pack.zip"}}}
        with mock.patch.object(stdio.Path, "cwd", return_value=self.aud):  # control: a live cwd is the workspace
            self.assertEqual(json.loads(stdio.handle_jsonrpc_request(req)["result"]["content"][0]["text"])["verified"], True)
        with mock.patch.object(stdio.Path, "cwd", side_effect=FileNotFoundError), mock.patch.object(stdio.sys, "stderr", io.StringIO()) as err:
            self.assertEqual(stdio.handle_jsonrpc_request(req), {"jsonrpc": "2.0", "id": 9, "error": {"code": -32000, "message": stdio.WORKSPACE_UNRESOLVED}})
            self.assertEqual((stdio.main(), err.getvalue()), (2, stdio.WORKSPACE_UNRESOLVED + "\n"))

    def test_binder_json_text_and_real_stdio_process(self) -> None:
        self.assertEqual(self._v({"binder_json": json.dumps(self.doc)})[0]["verified"], True)
        reqs = [{"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": "compliahead_verify_binder", "arguments": a}}
                for i, a in enumerate(({"binder_zip_b64": self.b64(self.signed), "authority_pub": self.pub},
                                       {"binder_zip_b64": self.b64(self.signed), "authority_pub": self.other}), 1)]
        proc = subprocess.run([PY, "-I", "-B", str(ROOT / "mcp/compliahead_mcp_server.py")], input="".join(json.dumps(r) + "\n" for r in reqs),
                              capture_output=True, text=True, timeout=120, check=False, env={**os.environ, "COMPLIAHEAD_ROOT": str(self.aud)})
        self.assertEqual(proc.returncode, 0, proc.stderr[-600:])
        outs = {r["id"]: json.loads(r["result"]["content"][0]["text"]) for r in map(json.loads, proc.stdout.splitlines())}
        self.assertEqual(((outs[1]["verified"], outs[1]["authenticated"]), (outs[2]["verified"], outs[2]["authenticated"])), ((True, True), (False, False)))
        self.assertFalse((self.aud / ".nomos42_data").exists())


class TestRestVerifyBinder(_Packs):
    def setUp(self) -> None:  # the source workspace: a gateway elsewhere has its own ledger, which the pack's snapshot would not prefix
        self.gw = DualModeOpenApiMcpGateway(self.src, bearer_token=TOKEN)
        (self.src / "pack.zip").write_bytes(self.unsigned)

    def _post(self, route: str, body: dict) -> tuple[int, dict]:
        return self.gw.dispatch_rest_request("POST", route, auth_header=f"Bearer {TOKEN}", body_bytes=json.dumps(body).encode(), content_type="application/json")

    def test_both_routes_verify_zip_packs_and_refuse_wrong_keys(self) -> None:
        for route in ("/api/v1/verify_binder", "/v1/verify-binder"):
            with self.subTest(route=route):
                code, out = self._post(route, {"binder_zip_b64": self.b64(self.signed), "authority_pub": self.pub})
                self.assertEqual((code, out["verified"], out["authenticated"], out["conformity"]), (200, True, True, "NOT CLAIMED"))
                code, out = self._post(route, {"binder_zip_b64": self.b64(self.signed), "authority_pub": json.dumps(self.other)})
                self.assertEqual((code, out["verified"], out["authenticated"]), (200, False, False))
                self.assertEqual(self._post(route, {"binder_path": "pack.zip"})[1]["verified"], True)
                code, out = self._post(route, {"binder_path": "../pack.zip"})
                self.assertEqual((code, out["errors"]), (400, ["PATH_TRAVERSAL_REJECTED"]))
                self.assertEqual(self._post(route, {"binder_path": "pack.zip", "authority_pub": "{x"})[0], 400)
                self.assertEqual(self._post(route, {"binder_path": "pack.zip", "stray": 1})[1]["error"], "JSON_OBJECT_WITH_BINDER_FIELDS_ONLY_REQUIRED")
        self.assertEqual(self.gw.dispatch_rest_request("POST", "/api/v1/verify_binder", body_bytes=b"{}", content_type="application/json")[0], 401)

    def test_four_mib_cap_applies_to_binder_routes_only(self) -> None:
        self.addCleanup((srv := self.gw.create_loopback_http_server(port=0, bind_and_activate=False)).server_close)
        mid = json.dumps({"binder_zip_b64": "A" * (3 * 1024 * 1024)}).encode()  # > 1 MiB (the old cap), < 4 MiB
        for route in ("/api/v1/verify_binder", "/v1/verify-binder"):
            code, raw = _http(srv, "POST", route, mid)
            self.assertEqual((code, json.loads(raw)["ok"], json.loads(raw)["verified"]), (200, True, False))  # accepted, then refused as a ZIP
            self.assertEqual(_http(srv, "POST", route, b" " * (VERIFY_BINDER_MAX_BODY_BYTES + 1))[0], 413)
        self.assertEqual(_http(srv, "POST", "/v1/scan", json.dumps({"content_text": "x" * (DEFAULT_MAX_BODY_BYTES + 10)}).encode())[0], 413)
        self.assertEqual(_http(srv, "POST", "/v1/scan", json.dumps({"content_text": "Release notes."}).encode())[0], 200)  # control

    def test_rest_and_mcp_export_emit_23_0_0_oscal_metadata(self) -> None:
        code, doc = self.gw.dispatch_rest_request("GET", "/v1/export?format=oscal", auth_header=f"Bearer {TOKEN}")
        meta = doc["assessment-results"]["metadata"]
        self.assertEqual((code, meta["version"], meta["title"], meta["oscal-version"]), (200, "23.16.2", bio.OSCAL_METADATA_TITLE, "1.1.2"))
        mcp_doc, err = _call("compliahead_export_evidence", self.gw.workspace_root, {"format": "oscal"})
        self.assertEqual(((m := mcp_doc["assessment-results"]["metadata"])["version"], m["title"], err), ("23.16.2", "CompliAhead OSCAL v1.1.2 Assessment Results", False))
        raw = EvidenceExporter(self.gw.workspace_root).export_artifact("oscal")
        self.assertEqual(raw["assessment-results"]["metadata"]["version"], "22.0.0")  # control: the engine output is stale and unedited
        self.assertEqual(bio.normalize_assessment_metadata(raw)["assessment-results"]["results"], raw["assessment-results"]["results"])
        spdx = EvidenceExporter(self.gw.workspace_root).export_artifact("spdx")
        self.assertIs(bio.normalize_assessment_metadata(spdx), spdx)  # other formats pass through unchanged
        self.assertNotIn("assessment-results", self.gw.dispatch_rest_request("GET", "/v1/export?format=spdx", auth_header=f"Bearer {TOKEN}")[1])


class TestStudioAuditorRoutes(_Packs):
    def setUp(self) -> None:
        self.studio = CommandCenterStudio(workspace_root=Path(self.enterContext(tempfile.TemporaryDirectory())).resolve(), origin="http://localhost:8432")
        self.hdr = {**STUDIO_HDR, "Origin": "http://localhost:8432", "X-CompliAhead-CSRF": self.studio.csrf_token}

    def _post(self, route: str, body: dict) -> tuple[int, dict]:
        return (r := self.studio.dispatch_request("POST", route, self.hdr, json.dumps(body).encode("utf-8")))[0], json.loads(r[2])

    def test_verify_routes_forward_authority_pub_and_refuse_malformed_keys(self) -> None:
        for route in ("/api/auditor/verify-binder-pack", "/api/auditor/verify-binder"):
            with self.subTest(route=route):
                code, out = self._post(route, {"binder_zip_b64": self.b64(self.signed), "authority_pub": self.pub})
                self.assertEqual((code, out["verification_status"], out["manifest_signature"]["signer_matches_pinned_key"]), (200, "SIGNED_INTEGRITY_VERIFIED", True))
                code, out = self._post(route, {"binder_zip_b64": self.b64(self.signed), "authority_pub": json.dumps(self.other)})
                self.assertEqual((code, out["integrity_ok"], out["verification_status"]), (200, False, "INTEGRITY_NOT_VERIFIED"))
                code, out = self._post(route, {"binder_zip_b64": self.b64(self.signed), "expected_key_id": self.pub["key_id"]})
                self.assertEqual((code, out["integrity_ok"], out["pinned_key_source"]), (200, True, "expected_key_id"))  # key_id is the coordinate digest
                code, out = self._post(route, {"binder_zip_b64": self.b64(self.signed), "expected_key_id": self.other["key_id"]})
                self.assertEqual((code, out["integrity_ok"]), (200, False))
                for bad in ({"authority_pub": "{x"}, {"authority_pub": dict(self.pub, qx="00" * 32)}, {"expected_key_id": "xyz"},
                            {"authority_pub": self.pub, "expected_key_id": "f" * 32}):
                    code, out = self._post(route, {"binder_zip_b64": self.b64(self.signed), **bad})
                    self.assertEqual((code, out["conformity_claimed"]), (400, False))
                self.assertEqual(self._post(route, {"binder_zip_b64": "%%%"})[0], 400)
        self.assertEqual(self._post("/api/auditor/verify-binder-pack", {"binder_zip_b64": self.b64(_tamper(self.signed)), "authority_pub": self.pub})[1]["integrity_ok"], False)
        (anchors := self.studio.workspace_root / ".nomos42_data" / "anchors").mkdir(parents=True, exist_ok=True)
        (anchors / "fim_authority_pub.json").write_text(json.dumps(self.pub), encoding="utf-8")  # enrol the signer in this temp workspace
        refusals = {"AUTHORITY_PUB_CONFLICTS_WITH_ENROLLED_KEY": {"authority_pub": self.other}}  # Studio honours a key id (test_v1_wave2_lane1)
        for route in ("/api/auditor/verify-binder-pack", "/api/auditor/verify-binder"):
            for err, bad in refusals.items():
                self.assertEqual(((r := self._post(route, {"binder_zip_b64": self.b64(self.signed), **bad}))[0], r[1]["error"]), (400, err), route)
            for ok in ({"authority_pub": self.pub}, {"expected_key_id": self.pub["key_id"]}):  # controls: the enrolled key itself
                self.assertEqual(self._post(route, {"binder_zip_b64": self.b64(self.signed), **ok})[1]["verification_status"], "SIGNED_INTEGRITY_VERIFIED", route)
        mcp = [_call("compliahead_verify_binder", self.studio.workspace_root, {"binder_zip_b64": self.b64(self.signed), **a})[0]
               for a in ({"authority_pub": self.other}, {"expected_key_id": self.other["key_id"]}, {}, {"expected_key_id": self.pub["key_id"]})]
        self.assertEqual([m["errors"] for m in mcp], [["AUTHORITY_PUB_CONFLICTS_WITH_ENROLLED_KEY"], ["EXPECTED_KEY_ID_CONFLICTS_WITH_ENROLLED_KEY"], [], []])  # MCP/REST
        self.assertEqual([(m["authenticated"], m["pinned_key_source"]) for m in mcp[2:]], [(True, "enrolled"), (True, "expected_key_id")])  # controls

    def test_readiness_doctor_is_offline_and_verifier_html_is_csp_hardened(self) -> None:
        code, hdrs, raw = self.studio.dispatch_request("GET", "/api/v1/readiness-doctor", STUDIO_HDR)
        rep = json.loads(raw)
        self.assertEqual((code, rep["network_used"], rep["conformity"], rep["mode"], rep["epistemic_basis"]["live_edge"]), (200, False, "NOT CLAIMED", "LOCAL_AUDIT", "NOT_PROBED"))
        self.assertIn("LIVE_EDGE", rep["not_checked"])
        self.assertEqual((rep["exit_code"], rep["ok"]), (2, False))  # an empty workspace is structurally incomplete, and says so
        self.assertIn("MCP_REGISTRY_MISSING:platforms/mcp_registry/server.json", rep["structural_failures"])
        (reg := self.studio.workspace_root / "platforms/mcp_registry").mkdir(parents=True)
        (reg / "server.json").write_text("{not json", encoding="utf-8")
        again = json.loads(self.studio.dispatch_request("GET", "/api/v1/readiness-doctor", STUDIO_HDR)[2])
        self.assertIn("MCP_REGISTRY_NOT_JSON:platforms/mcp_registry/server.json", again["structural_failures"])  # it read this workspace
        code, hdrs, raw = self.studio.dispatch_request("GET", "/api/auditor/offline-verifier.html", STUDIO_HDR)
        csp, html = hdrs["Content-Security-Policy"], raw.decode("utf-8")
        self.assertEqual((code, hdrs["Content-Type"], hdrs["X-Content-Type-Options"]), (200, "text/html; charset=utf-8", "nosniff"))
        for needle in ("connect-src 'none'", "default-src 'none'", "frame-ancestors 'none'", "script-src 'sha256-", "style-src 'sha256-"):
            self.assertIn(needle, csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertTrue(html.lower().startswith("<!doctype html") and "<script>" in html and 'src="offline_auditor_verifier.js"' not in html)
        caps = json.loads(self.studio.dispatch_request("GET", "/api/v1/capabilities", STUDIO_HDR)[2])
        self.assertTrue({"/api/v1/readiness-doctor", "/api/auditor/offline-verifier.html"} <= {r["path"] for r in caps["routes"]})
        self.assertEqual(self.studio.dispatch_request("GET", "/api/auditor/offline-verifier.htm", STUDIO_HDR)[0], 404)  # control


class TestInstalledWorkspaceGuard(unittest.TestCase):
    def test_default_workspace_root_rules(self) -> None:
        self.assertEqual(stdio.default_workspace_root(ROOT), ROOT)  # a checkout keeps its own root
        with tempfile.TemporaryDirectory() as tmp:
            fake = _seed(Path(tmp) / "lib/python3.15/site-packages")  # even with the core values file present, never the workspace
            for pkg in (fake, Path(tmp) / "usr/lib/python3/dist-packages", Path(tmp) / "unpacked"):
                self.assertEqual(stdio.default_workspace_root(pkg), Path.cwd().resolve(), str(pkg))

    def test_real_wheel_writes_no_site_packages_data_and_status_survives_unbootstrapped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            (dist := base / "dist").mkdir()
            site = base / "venv/lib/python3.15/site-packages"
            crs.extract_wheel_safely(Path(build_pep427_wheel(ROOT, dist)["wheel_path"]), site)  # the shipped layout: `compliahead_mcp/`, `governance/`
            server = site / "compliahead_mcp/compliahead_mcp_server.py"
            self.assertEqual((server.is_file(), (site / "governance/brand_tokens.json").is_file(), (site / "governance/CORE-VALUES-MASTER.md").exists()), (True, True, False))
            bare, project = Path(tempfile.mkdtemp(dir=base)), _seed(base / "project")
            env = {k: v for k, v in os.environ.items() if k not in ("COMPLIAHEAD_ROOT", "COMPLIAHEAD_WORKSPACE_ROOT", "NOMOS_WORKSPACE_ROOT")}
            names = ("compliahead_status", "compliahead_brand_sync_check", "compliahead_readiness_status")
            reqs = "".join(json.dumps({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": n, "arguments": {}}}) + "\n" for i, n in enumerate(names, 1))
            outs = {}
            for label, cwd in (("bare", bare), ("project", project)):
                proc = subprocess.run([PY, "-I", "-B", str(server)], input=reqs, capture_output=True, text=True, timeout=180, cwd=cwd, env=env, check=False)
                self.assertEqual(proc.returncode, 0, proc.stderr[-800:])
                outs[label] = {r["id"]: (json.loads(r["result"]["content"][0]["text"]), r["result"]["isError"]) for r in map(json.loads, proc.stdout.splitlines())}
            status, err = outs["bare"][1]
            self.assertEqual((status["bootstrapped"], status["alerts"], status["workspace"], err), (False, ["WORKSPACE_NOT_BOOTSTRAPPED"], str(bare), False))
            self.assertEqual(((brand := outs["bare"][2][0])["repo_checkout_detected"], brand["checked_count"], brand["aligned"]), (False, 0, False))
            self.assertEqual((outs["project"][1][1], outs["project"][1][0]["profile"] is not None), (False, True))  # control: a real ledger was built
            self.assertEqual((os.path.lexists(bare / ".nomos42_data"), (project / ".nomos42_data").is_dir(), list(site.rglob(".nomos42_data"))), (False, True, []))

    def test_checkout_brand_summary_keeps_strict_surface_checks(self) -> None:
        self.assertEqual(brand_alignment_summary(ROOT), {"aligned": True, "checked_count": 21, "extended_checked_count": 12, "mismatches": []})  # exact keys
        self.assertTrue(bio.repo_checkout_detected(ROOT))


class TestZzRepositoryResidue(unittest.TestCase):
    def test_suite_left_no_nomos42_data_in_the_repository(self) -> None:
        self.assertEqual(_repo_data_state(), REPO_STATE)


if __name__ == "__main__":
    unittest.main()
