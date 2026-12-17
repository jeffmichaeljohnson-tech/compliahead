"""Next-Wave Lane 5: dedicated Optical Glass Hub (`RF-NW-03`), clean-room wheel MCP stdio + v1 CLI smoke, 12/12 oracles, 55/55 readiness.

1. `index.html` is a distinct, script-free, CSP-hardened five-card Hub styled only by `atlas_hub.css`; `_wave3_artifacts_ok` passes it and
   fails closed on each single Hub or stylesheet defect. Every present Next-Wave / Wave-5 / Wave-6 suite is a regular file <= 380 LOC.
2. The unpacked wheel's `compliahead_mcp` server lists exactly the `compliahead_*` tools of `mcp/nomos_mcp_server.py` (never hardcoded);
   its own `compliahead` entry point runs the v1 smoke; each break fails closed.
"""
from __future__ import annotations

import html.parser
import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine import SAFE_ENV_PATH  # noqa: E402
from readiness import clean_room_smoke as crs  # noqa: E402
from readiness.verifier import ReadinessOracle  # noqa: E402
from readiness.verify_genesis import ALLOWED_REQ_KEYS  # noqa: E402
from scripts.build_release_distributions import build_all_release_distributions  # noqa: E402
from standards.acceptance_oracles import v1_oracles  # noqa: E402
from standards.acceptance_oracles.oracle_runner import run_all_acceptance_oracles  # noqa: E402

inferred_anger_or_yelling: bool = False

ATLAS = ROOT / "apps/architecture_atlas"
HUB, HUB_CSS, ATLAS_HTML = ATLAS / "index.html", ATLAS / "atlas_hub.css", ATLAS / "CompliAhead_Architecture_and_Roadmap_Atlas.html"
LOCK = ROOT / "governance/REQUIREMENTS_LOCK.json"
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; "
       "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
CARD_HREFS = ["CompliAhead_Architecture_and_Roadmap_Atlas.html", "CompliAhead_Route_and_Architecture_Decision_Studio.html",
              "CompliAhead_OS_Layer_Optical_Glass_V5.html", "CompliAhead_Organizer_Home_Optical_Glass_V1.html", "http://localhost:8432/os-layer"]
BANNER = "Conformity: NOT CLAIMED — Cryptographic Evidence Integrity Verified; Accredited Human Lead Auditor Attestation Required"
TOKENS = ("REQ-48", "1A + 2A + 3A + 4A + Glacier", "55/55", "21/21", "12/12", "seq_no = 46", BANNER)
LOC_CAPS = {"standards/acceptance_oracles/v1_oracles.py": 345, "readiness/clean_room_smoke.py": 295,
            "apps/architecture_atlas/architecture_atlas.js": 365, "apps/architecture_atlas/atlas_hub.css": 90,
            "tests/test_v1_wave2_lane4_readiness_and_oracles.py": 380, "tests/test_v1_wave2_lane5_architecture_atlas_v1.py": 380,
            "tests/test_v1_wave3_lane5_atlas_and_readiness.py": 380, "tests/test_v1_nw_lane5_atlas_hub_cleanroom_and_oracles.py": 380}


def _single_link(path: Path) -> bool:
    return path.is_file() and not path.is_symlink() and os.lstat(path).st_nlink == 1


def _hub_tags() -> list[tuple[str, dict[str, str]]]:
    tags: list[tuple[str, dict[str, str]]] = []
    parser = html.parser.HTMLParser(convert_charrefs=True)
    parser.handle_starttag = lambda tag, attrs: tags.append((tag, {k: v or "" for k, v in attrs}))
    parser.feed(HUB.read_text(encoding="utf-8"))
    return tags


class TestDedicatedHubStatic(unittest.TestCase):
    def test_regular_files_loc_caps_and_neutrality_flags(self) -> None:
        for rel, cap in LOC_CAPS.items():
            with self.subTest(rel=rel):
                self.assertTrue(_single_link(ROOT / rel))
                self.assertLessEqual(len((ROOT / rel).read_text(encoding="utf-8").splitlines()), cap)
        self.assertTrue(_single_link(HUB))
        self.assertTrue(65 <= len(HUB.read_text(encoding="utf-8").splitlines()) <= 120)
        self.assertNotEqual(HUB.read_bytes(), ATLAS_HTML.read_bytes())
        for module in (v1_oracles, crs, sys.modules[__name__]):
            self.assertIs(module.inferred_anger_or_yelling, False)

    def test_exact_csp_single_stylesheet_and_zero_inline_style_or_script(self) -> None:
        tags, text = _hub_tags(), HUB.read_text(encoding="utf-8")
        csp = [a["content"] for t, a in tags if t == "meta" and a.get("http-equiv") == "Content-Security-Policy"]
        self.assertEqual(csp, [CSP])
        self.assertEqual([(a.get("rel"), a.get("href")) for t, a in tags if t == "link"], [("stylesheet", "atlas_hub.css")])
        self.assertEqual([t for t, _ in tags if t in ("script", "style", "iframe", "object", "embed", "form", "img")], [])
        self.assertFalse(any("style" in a or any(k.startswith("on") for k in a) for _, a in tags))
        for banned in ("<style", "style=", "<script", "javascript:", "@import"):
            self.assertNotIn(banned, text.lower())

    def test_five_cards_link_existing_pages_and_the_loopback_route(self) -> None:
        hrefs = [a["href"] for t, a in _hub_tags() if t == "a" and "cta" in a.get("class", "").split()]
        self.assertEqual(hrefs, CARD_HREFS)
        self.assertEqual(sum(1 for t, a in _hub_tags() if t == "article" and "card" in a.get("class", "").split()), 5)
        for href in CARD_HREFS[:4]:
            with self.subTest(href=href):
                self.assertTrue(_single_link(ATLAS / href))
        text = HUB.read_text(encoding="utf-8")  # the single absolute URL is the loopback route on port 8432
        self.assertEqual((text.count("http://"), text.count("http://localhost:8432/"), text.count("https://")), (1, 1, 0))

    def test_governance_tokens_and_verbatim_conformity_banner(self) -> None:
        text = HUB.read_text(encoding="utf-8")
        for token in TOKENS:
            with self.subTest(token=token):
                self.assertIn(token, text)
        for stale in ("50/50", "seq_no = 47 sealed", "CONFORMITY: CLAIMED", "Conformity: CLAIMED"):
            self.assertNotIn(stale, text)

    def test_hub_css_tokens_focus_ring_responsive_grid_and_offline(self) -> None:
        css = HUB_CSS.read_text(encoding="utf-8")
        for needle in ("--ca-glass", "--ca-specular", "--ca-focus", ":focus-visible", "repeat(auto-fit", "@media (max-width",
                       "prefers-reduced-transparency", "forced-colors", ".card", ".cta", ".stat-row"):
            with self.subTest(needle=needle):
                self.assertIn(needle, css)
        for banned in ("@import", "url(", "http", "expression("):
            self.assertNotIn(banned, css)
        self.assertEqual(css.count("{"), css.count("}"))


class TestHubGateFailsClosed(unittest.TestCase):
    """`_wave3_artifacts_ok` over a minimal tempdir: the real Hub/CSS/Atlas pass, then each single defect fails closed."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ws = Path(tmp.name)
        (self.ws / "apps/architecture_atlas").mkdir(parents=True)
        (self.ws / "tests").mkdir()
        for src in (HUB, HUB_CSS, ATLAS_HTML):
            shutil.copyfile(src, self.ws / "apps/architecture_atlas" / src.name)
        self.hub, self.css = self.ws / "apps/architecture_atlas/index.html", self.ws / "apps/architecture_atlas/atlas_hub.css"
        self.hub_raw, self.css_raw = HUB.read_bytes(), HUB_CSS.read_bytes()

    def _ok(self) -> bool:
        return v1_oracles._wave3_artifacts_ok(self.ws)

    def _restore(self) -> None:
        for fp, raw in ((self.hub, self.hub_raw), (self.css, self.css_raw)):
            if fp.is_dir() and not fp.is_symlink():
                fp.rmdir()
            elif os.path.lexists(fp):
                fp.unlink()
            fp.write_bytes(raw)

    def test_control_passes_and_the_stylesheet_is_optional(self) -> None:
        self.assertTrue(self._ok())
        self.css.unlink()
        self.assertTrue(self._ok())

    def test_each_hub_content_defect_fails_closed(self) -> None:
        cases = {f"drop:{n}": self.hub_raw.replace(n.encode(), b"") for n in v1_oracles._HUB_NEEDLES}
        cases.update({
            "atlas_copy": ATLAS_HTML.read_bytes(),
            "style_element": self.hub_raw.replace(b"</head>", b"<style>p{}</style></head>", 1),
            "style_attribute": self.hub_raw.replace(b"<main", b'<main style="x"', 1),
            "uppercase_style_attribute": self.hub_raw.replace(b"<main", b'<main STYLE="x"', 1),
            "not_html": self.hub_raw.replace(b'<html lang="en">', b"").replace(b"</html>", b""),
            "csp_meta_renamed": self.hub_raw.replace(b'http-equiv="Content-Security-Policy"', b'name="x-csp"', 1),  # body still names connect-src
            "csp_unsafe_inline": self.hub_raw.replace(b"script-src 'self';", b"script-src 'self' 'UNSAFE-INLINE';", 1),
            "csp_duplicated": self.hub_raw.replace(b'<meta name="referrer"', next(ln for ln in self.hub_raw.splitlines(True) if b"Content-Security" in ln) + b'<meta name="referrer"', 1),
            "stylesheet_as_preload": self.hub_raw.replace(b'rel="stylesheet" href="atlas_hub.css"', b'rel="preload" href="atlas_hub.css"', 1),
            "inline_script": self.hub_raw.replace(b"</body>", b"<script>1</script></body>", 1),
            "non_utf8": self.hub_raw + b"\xff\xfe",
            "empty": b"",
        })
        self.assertTrue(self._ok())
        for label, raw in cases.items():
            with self.subTest(case=label):
                self.assertNotEqual(raw, self.hub_raw)
                self.hub.write_bytes(raw)
                self.assertFalse(self._ok())
                self._restore()
                self.assertTrue(self._ok())

    def test_stylesheet_and_hub_link_defects_fail_closed(self) -> None:
        (outside := self.ws / "outside.bin").write_bytes(self.css_raw)

        swap = lambda fp, make: (fp.unlink(), make(fp))  # noqa: E731
        symlink, hardlink, directory = (lambda fp: swap(fp, lambda p: os.symlink(outside, p))), (lambda fp: swap(fp, lambda p: os.link(outside, p))), (lambda fp: swap(fp, Path.mkdir))
        cases = (
            ("css_empty", lambda: self.css.write_bytes(b"")), ("css_whitespace", lambda: self.css.write_bytes(b" \n\t\n")),
            ("css_non_utf8", lambda: self.css.write_bytes(b"\xff\xfe{}")), ("css_symlink", lambda: symlink(self.css)),
            ("css_hardlink", lambda: hardlink(self.css)), ("css_directory", lambda: directory(self.css)),
            ("hub_symlink", lambda: (outside.write_bytes(self.hub_raw), symlink(self.hub))),
            ("hub_hardlink", lambda: (outside.write_bytes(self.hub_raw), hardlink(self.hub))), ("hub_missing", lambda: self.hub.unlink()),
        )
        for label, mutate in cases:
            with self.subTest(case=label):
                mutate()
                self.assertFalse(self._ok())
                self._restore()
                outside.write_bytes(self.css_raw)
                self.assertTrue(self._ok())


class TestOraclesReadinessAndLock(unittest.TestCase):
    def test_oracle_12_hub_refusal_is_load_bearing(self) -> None:
        self.assertEqual(v1_oracles.oracle_12_signed_updater_and_docket_normalizer()[:2], (True, True))
        with mock.patch.object(v1_oracles, "_hub_ok", lambda raw: True):
            self.assertEqual(v1_oracles.oracle_12_signed_updater_and_docket_normalizer()[:2], (True, False))
        with mock.patch.object(v1_oracles, "_HUB_NEEDLES", (*v1_oracles._HUB_NEEDLES, "NEEDLE_ABSENT_FROM_THE_HUB")):
            self.assertEqual(v1_oracles.oracle_12_signed_updater_and_docket_normalizer()[0], False)

    def test_twelve_of_twelve_oracles_and_55_of_55_readiness_on_root(self) -> None:
        ora = run_all_acceptance_oracles(ROOT)
        self.assertTrue(ora["all_passed"], [r for r in ora["results"] if not r["passed"]])
        self.assertEqual((ora["oracles_executed"], ora["positive_assertions"], ora["negative_falsifications"]), (12, 12, 12))
        rep = ReadinessOracle(ROOT).verify_all(run_tests=False)
        self.assertEqual((rep["total_count"], rep["verified_count"]), (55, 55), [r for r in rep["requirements_status"] if r["issues"]])
        self.assertTrue(rep["all_verified"], rep["directory_sweep"])

    def test_lock_registers_hub_css_and_this_suite_only(self) -> None:
        raw = LOCK.read_text(encoding="utf-8")
        self.assertEqual(raw, json.dumps(json.loads(raw), indent=2, sort_keys=True) + "\n")
        reqs = {r["req_id"]: r for r in json.loads(raw)["requirements"]}
        self.assertEqual(sorted(reqs), [f"REQ-{i:02d}" for i in range(1, 56)])
        self.assertEqual(set(req55 := reqs["REQ-55"]), set(ALLOWED_REQ_KEYS))
        for rel in ("apps/architecture_atlas/atlas_hub.css", "apps/architecture_atlas/index.html", "tests/test_v1_nw_lane5_atlas_hub_cleanroom_and_oracles.py"):
            with self.subTest(rel=rel):
                self.assertEqual(req55["required_files"].count(rel), 1)
                self.assertTrue(_single_link(ROOT / rel))
        from tests.test_v1_wave2_lane4_readiness_and_oracles import W5_SUITES, W6_SUITES  # noqa: PLC0415
        bound = {r for req in reqs.values() for r in req["required_files"] if r.startswith(tuple(f"tests/test_v1_{w}_lane" for w in ("nw", "w5", "w6")))}
        present = sorted(f"tests/{p.name}" for w in ("nw", "w5", "w6") for p in (ROOT / "tests").glob(f"test_v1_{w}_lane*.py"))  # any lane number
        for rel in sorted(bound | set(present) | {f"tests/{n}" for n in W6_SUITES if os.path.lexists(ROOT / "tests" / n)}):  # merged lanes add files
            self.assertTrue(_single_link(ROOT / rel) and len((ROOT / rel).read_text(encoding="utf-8").splitlines()) <= 380, rel)
        self.assertEqual(([r for r in present if r.startswith("tests/test_v1_nw_lane") and r not in bound],  # every NW suite stays bound
                          [r for r in present if r.startswith(("tests/test_v1_w5_lane", "tests/test_v1_w6_lane")) and r[6:] not in W5_SUITES + W6_SUITES]), ([], []))
        self.assertNotIn("byte-identical", req55["description"])
        self.assertIn("dedicated Atlas Hub", req55["description"])

    def test_lane4_allowlist_admits_next_wave_and_past_work_suites_post_merge(self) -> None:
        from tests import test_v1_wave2_lane4_readiness_and_oracles as lane4  # noqa: PLC0415

        def run_with(extra: str) -> unittest.TestResult:
            reqs = lane4._lock_reqs()
            reqs["REQ-55"] = {**reqs["REQ-55"], "required_files": [*reqs["REQ-55"]["required_files"], extra]}
            result = unittest.TestResult()
            with mock.patch.object(lane4, "_lock_reqs", lambda: reqs):
                lane4.TestRequirementsLockV1Wave2("test_new_entries_reference_only_seq45_or_lane4_paths").run(result)
            return result

        admitted = [f"tests/test_v1_nw_lane{i}_{s}.py" for i, s in enumerate(lane4.NW_SUITES, 1)] + [f"tests/test_past_work_refactor_track_{t}.py" for t in "ab"]
        for rel in admitted + [f"tests/{n}" for n in lane4.W5_SUITES + lane4.W6_SUITES]:
            with self.subTest(rel=rel):
                self.assertTrue(run_with(rel).wasSuccessful())
        for rel in [f"tests/test_v1_{w}_lane{n}_{s}.py" for w, n, s in (("nw", 6, "unlisted"), ("nw", 1, "atlas_hub_cleanroom_and_oracles"), ("w5", 6, "unlisted"),
                    ("w5", 1, "convergence_atlas_and_e2e"), ("w6", 6, "unlisted"), ("w6", 1, "cleanroom_oracles_and_atlas"))]:  # controls: unlisted or misnumbered
            self.assertEqual(len(run_with(rel).failures), 1, rel)


def _replies(names: list[str], *extra: dict) -> str:
    rows = [{"jsonrpc": "2.0", "id": 1, "result": {"serverInfo": {"name": "CompliAhead"}}},
            {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": n} for n in names]}}, *extra]
    return "".join(json.dumps(r) + "\n" for r in rows)


class TestCleanRoomChecksFailClosed(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.names = crs.source_mcp_tool_names(ROOT)

    def test_source_declares_unique_compliahead_tools(self) -> None:
        self.assertGreaterEqual(len(self.names), 6)
        self.assertEqual(len(set(self.names)), len(self.names))
        self.assertTrue(all(n.startswith("compliahead_") for n in self.names), self.names)

    def test_mcp_reply_check_positive_then_each_defect(self) -> None:
        self.assertEqual(crs.check_mcp_stdio_output(0, _replies(self.names), self.names), (self.names, []))
        cases = (
            ("returncode", 1, _replies(self.names), self.names), ("missing_tool", 0, _replies(self.names[:-1]), self.names),
            ("legacy_tool", 0, _replies([*self.names, "nomos_status"]), self.names),
            ("reordered", 0, _replies(self.names[::-1]), self.names), ("empty_expected", 0, _replies([]), []),
            ("unprefixed_both", 0, _replies(["status"]), ["status"]),
            ("extra_reply", 0, _replies(self.names, {"jsonrpc": "2.0", "id": 3, "result": {}}), self.names),
            ("error_reply", 0, _replies(self.names).replace('"id": 2, "result"', '"id": 2, "error": {"code": -1}, "result"'), self.names),
            ("non_json", 0, _replies(self.names) + "not json\n", self.names), ("no_output", 0, "", self.names),
            ("non_object", 0, "[1, 2]\n", self.names),
        )
        for label, rc, stdout, expected in cases:
            with self.subTest(case=label):
                self.assertNotEqual(crs.check_mcp_stdio_output(rc, stdout, expected)[1], [])

    def test_cli_check_positive_then_each_defect(self) -> None:
        tsa, um = crs.V1_CLI_SMOKE[0], crs.V1_CLI_SMOKE[1]
        good = json.dumps(doc := {"ok": True, "mode": "SYNTHETIC_SELF_TEST", "checks": {"token_parsed": True, "digest_matched": True}})
        self.assertEqual(crs.check_v1_cli_output(tsa, 0, good), [])
        self.assertEqual(crs.check_v1_cli_output(um, 0, "usage: compliahead updater-manifest [-h]\n"), [])
        bad_docs = ({**doc, "ok": False}, {**doc, "mode": "LIVE"}, {"ok": True, "mode": "SYNTHETIC_SELF_TEST"}, {**doc, "checks": {}},
                    {**doc, "checks": {"token_parsed": True, "digest_matched": False}}, {**doc, "checks": {"a": 1}}, {**doc, "checks": [True]})
        for argv, rc, out in ((tsa, 2, good), *((tsa, 0, json.dumps(d)) for d in bad_docs), (tsa, 0, "[true]"), (tsa, 0, "not json"),
                              (um, 0, "usage: compliahead status\n"), (um, 0, ""), (um, 1, "usage: compliahead updater-manifest")):
            with self.subTest(argv=argv, rc=rc, out=out[:30]):
                self.assertNotEqual(crs.check_v1_cli_output(argv, rc, out), [])

    def test_unsafe_wheel_members_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for label, name, mode in (("traversal", "../escape.py", 0o644), ("absolute", "/abs.py", 0o644), ("symlink", "link.py", 0o120777)):
                with self.subTest(case=label):
                    whl, dest = base / f"{label}.whl", base / f"dest_{label}"
                    dest.mkdir()
                    with zipfile.ZipFile(whl, "w") as zf:
                        info = zipfile.ZipInfo(name)
                        info.external_attr = mode << 16
                        zf.writestr(info, b"x = 1\n")
                    with self.assertRaises(PermissionError):
                        crs.extract_wheel_safely(whl, dest)
                    self.assertEqual(list(dest.iterdir()), [])
            self.assertFalse((base / "escape.py").exists())  # `dest_traversal/../escape.py` would have landed here

    def test_a_hung_child_is_reported_not_raised(self) -> None:
        rep = crs._run_bounded([crs.resolve_portable_python(), "-I", "-c", "import sys,time; print('started', flush=True); time.sleep(30)"], 1)
        self.assertEqual((rep.returncode, rep.stdout, rep.stderr), (-9, "started\n", "TIMEOUT_AFTER_1s"))  # str(bytes) would read "b'started\\n'"


class TestCleanRoomWheelEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="nw5_cleanroom_")
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.base = Path(cls._tmp.name).resolve()
        cls.wheel = Path(build_all_release_distributions(ROOT, output_dir=cls.base / "dist")["wheel"]["wheel_path"])
        cls.smoke = crs.run_clean_room_smoke_test(ROOT)
        cls.names = crs.source_mcp_tool_names(ROOT)

    def _unpacked(self, label: str) -> tuple[Path, Path, dict[str, str]]:
        pkgs, ext = self.base / f"pkgs_{label}", self.base / f"ext_{label}"
        for d in (pkgs, ext):
            d.mkdir()
        crs.extract_wheel_safely(self.wheel, pkgs)
        env = {"PATH": SAFE_ENV_PATH, "HOME": str(self.base), "TMPDIR": str(self.base), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
               "PYTHONSAFEPATH": "1", "PYTHONNOUSERSITE": "1", "CLEAN_SITE_PACKAGES": str(pkgs), "FORBIDDEN_SOURCE_REPO": str(ROOT)}
        return pkgs, ext, env

    def _verify(self, pkgs: Path, ext: Path, env: dict[str, str]) -> dict:
        return crs.verify_clean_room_wheel_install(pkgs, ext, env, crs.resolve_portable_python(), ROOT)

    def test_smoke_reports_every_source_tool_and_the_v1_cli(self) -> None:
        smoke = self.smoke
        self.assertTrue(smoke["clean_room_verified"], smoke)
        self.assertEqual((smoke["mcp_stdio_tools_count"], smoke["v1_cli_smoke_ok"]), (len(self.names), True))
        self.assertEqual(smoke["wheel_install"]["mcp_tool_names"], self.names)
        self.assertEqual((smoke["wheel_install"]["errors"], smoke["wheel_install"]["console_script"]), ([], "bootstrap.cli_main:main"))
        self.assertTrue(smoke["external_dogfood"]["publish_allowed"])
        self.assertTrue(smoke["wheel_record"]["record_verified"])

    def test_control_then_removed_mcp_server_fails_closed(self) -> None:
        pkgs, ext, env = self._unpacked("mcp")
        self.assertTrue(self._verify(pkgs, ext, env)["wheel_install_verified"])  # control on the same unpacked tree
        (pkgs / "compliahead_mcp" / "compliahead_mcp_server.py").unlink()
        rep = self._verify(pkgs, ext, env)
        self.assertEqual((rep["wheel_install_verified"], rep["mcp_stdio_tools_count"], rep["v1_cli_smoke_ok"]), (False, 0, True))

    def test_trimmed_tool_list_in_the_wheel_fails_closed(self) -> None:
        pkgs, ext, env = self._unpacked("trim")
        server = pkgs / "compliahead_mcp" / "nomos_mcp_server.py"
        original = server.read_text(encoding="utf-8")
        trimmed = original.replace('result = {"tools": MCP_TOOLS_SPEC}', 'result = {"tools": MCP_TOOLS_SPEC[:-1]}', 1)
        self.assertNotEqual(trimmed, original)  # the defect must actually be injected, or this case would pass vacuously
        server.write_text(trimmed, encoding="utf-8")
        rep = self._verify(pkgs, ext, env)
        self.assertFalse(rep["wheel_install_verified"])
        self.assertTrue(any(e.startswith("MCP_TOOLS_MISMATCH:") for e in rep["errors"]), rep["errors"])

    def test_broken_foreign_or_missing_entry_point_fails_closed(self) -> None:
        pkgs, ext, env = self._unpacked("entry")
        eps = next(pkgs.glob("*.dist-info/entry_points.txt"))
        for label, body, needle in (("missing_module", "bootstrap.no_such_module:main", "LOADED_OUTSIDE_WHEEL:None"),
                                    ("outside_wheel", "json:dumps", "LOADED_OUTSIDE_WHEEL:")):
            with self.subTest(case=label):
                eps.write_text(f"[console_scripts]\ncompliahead = {body}\n", encoding="utf-8")
                rep = self._verify(pkgs, ext, env)
                self.assertEqual((rep["wheel_install_verified"], rep["v1_cli_smoke_ok"]), (False, False))
                self.assertTrue(any(needle in e for e in rep["errors"]), rep["errors"])
        for label, raw in (("malformed", b"compliahead = bootstrap.cli_main:main\n[[["), ("non_utf8", b"[console_scripts]\ncompliahead = \xff\n")):
            with self.subTest(case=label):
                eps.write_bytes(raw)
                rep = self._verify(pkgs, ext, env)
                self.assertEqual((rep["wheel_install_verified"], rep["errors"][-1]), (False, "WHEEL_ENTRY_POINT_MISSING:1"))  # one file, unreadable
        eps.unlink()
        rep = self._verify(pkgs, ext, env)
        self.assertEqual((rep["v1_cli_smoke_ok"], rep["errors"][-1]), (False, "WHEEL_ENTRY_POINT_MISSING:0"))


if __name__ == "__main__":
    unittest.main()
