"""V1 Wave 2 Lane 5: Architecture Atlas v1 GA state, static CSP hygiene, NODE_DETAILS coverage, Node VM behaviour.

Epistemic gate: sibling Wave-2 paths (lanes 1-4) and live 55/12/21 counts are asserted only when `cloud/https_transport_guard.py`
exists (merged seq_no = 46 tree); in isolated lane5 that test reports as skipped. Baseline seq_no = 45 paths are always asserted.
"""
from __future__ import annotations

import fnmatch
import html.parser
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

inferred_anger_or_yelling: bool = False

ROOT = Path(__file__).resolve().parents[1]
ATLAS = ROOT / "apps/architecture_atlas"
ATLAS_HTML = ATLAS / "CompliAhead_Architecture_and_Roadmap_Atlas.html"
ATLAS_JS = ATLAS / "architecture_atlas.js"
ATLAS_CSS = ATLAS / "architecture_atlas.css"
STUDIO_HTML = ATLAS / "CompliAhead_Route_and_Architecture_Decision_Studio.html"
HUB_HTML = ATLAS / "index.html"
HUB_CSS = ATLAS / "atlas_hub.css"  # the dedicated Hub's only stylesheet (index.html is no longer an Atlas copy)
OWNED = (ATLAS_HTML, ATLAS_JS, ATLAS_CSS, STUDIO_HTML, HUB_HTML, HUB_CSS, Path(__file__).resolve())
HTML_FILES = (ATLAS_HTML, STUDIO_HTML, HUB_HTML)
NODE = shutil.which("node") or ("/opt/homebrew/bin/node" if Path("/opt/homebrew/bin/node").exists() else None)
WAVE2_MERGED = (ROOT / "cloud/https_transport_guard.py").is_file()
SIBLING_WAVE2_PATHS = (
    "cloud/https_transport_guard.py", "bootstrap/fs_file_lock.py", "bootstrap/cli_v1_commands.py",
    "apps/desktop_shell/src-tauri/src/workspace_paths.rs", "scripts/stage_tauri_runtime.py",
    "scripts/category_b_desktop_notarize.py", "scripts/category_b_domain_and_store_preflight.py",
    "platforms/windsurf_plugin/", "standards/acceptance_oracles/v1_oracles.py", "cloud/supabase/config.toml",
)
PLAINTEXT_RE = re.compile(r"\bhttp:/{2}(?!(?:localhost|127\.0\.0\.1|\[::1\])[:/])", re.IGNORECASE)
STUDIO_IDS = (
    "sim-url-text", "sim-url-target", "sim-surface-stage", "sim-surface-kicker", "sim-surface-heading", "sim-surface-body",
    "sim-metric-surface", "sim-metric-shell", "sim-metric-onboard", "sim-metric-ceremony", "sim-tray-pill", "sim-tray-label",
    "sim-dock-ca", "sim-dock-caption", "sim-hotkey-badge", "ballot-output", "custom-notes", "copy-ballot-btn",
    "reset-recommended-btn", "copy-feedback",
)
STUDIO_ATTR_COUNTS = {"data-decision": 12, "data-value": 12, "data-wp": 3, "data-sim-user": 2, "data-sim-route": 4}
MODULE_NAMES = (
    "https_transport_guard", "fs_file_lock", "cli_v1_commands", "workspace_paths.rs", "offline_auditor_verifier.js",
    "stage_tauri_runtime", "category_b_desktop_notarize", "category_b_domain_and_store_preflight", "windsurf_plugin",
    "v1_oracles", "zk_companion_relay", "config.toml", "derBigInt", "CA1.", "CA1P.", "diff_sha256", "ubuntu-24.04",
    "grok_plugin", "cursor_plugin", "service_manifests", "001_zk_braid_shadow_rls.sql",
)
VOID = {"meta", "link", "br", "img", "input", "hr", "source", "area", "base", "col", "embed", "wbr"}


class _Tree(html.parser.HTMLParser):
    """Build a {tag, attrs, children} tree for the Node DOM double; inline <script> bodies are recorded."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root: dict = {"tag": "#document", "attrs": {}, "children": []}
        self.stack = [self.root]
        self.script_bodies: list[str] = []

    def handle_starttag(self, tag, attrs):
        node = {"tag": tag, "attrs": {k: v or "" for k, v in attrs}, "children": []}
        self.stack[-1]["children"].append(node)
        if tag not in VOID:
            self.stack.append(node)

    def handle_startendtag(self, tag, attrs):
        self.stack[-1]["children"].append({"tag": tag, "attrs": {k: v or "" for k, v in attrs}, "children": []})

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, 0, -1):
            if self.stack[i]["tag"] == tag:
                del self.stack[i:]
                return

    def handle_data(self, data):
        if self.stack[-1]["tag"] == "script" and data.strip():
            self.script_bodies.append(data)


def _parse(path: Path) -> _Tree:
    (tree := _Tree()).feed(path.read_text(encoding="utf-8"))
    return tree


def _walk(node: dict):
    yield node
    for child in node["children"]:
        yield from _walk(child)


NODE_HARNESS = r"""
const fs = require("fs"), vm = require("vm");
const [jsPath, treePath] = process.argv.slice(1);
const raw = JSON.parse(fs.readFileSync(treePath, "utf8"));
const all = [];
function build(n, parent) {
  const el = { tagName: n.tag, attrs: Object.assign({}, n.attrs), children: [], parentNode: parent, listeners: {},
    textContent: "", hidden: Object.prototype.hasOwnProperty.call(n.attrs, "hidden") };
  el.getAttribute = (k) => (Object.prototype.hasOwnProperty.call(el.attrs, k) ? el.attrs[k] : null);
  el.setAttribute = (k, v) => { el.attrs[k] = String(v); };
  el.addEventListener = (ev, fn) => { (el.listeners[ev] = el.listeners[ev] || []).push(fn); };
  el.fire = (ev, extra) => (el.listeners[ev] || []).forEach((fn) => fn(Object.assign({ currentTarget: el, target: el, preventDefault() {} }, extra || {})));
  const cls = () => (el.attrs["class"] || "").split(/\s+/).filter(Boolean);
  Object.defineProperty(el, "className", { get: () => el.attrs["class"] || "", set: (v) => { el.attrs["class"] = String(v); } });
  el.classList = {
    contains: (c) => cls().includes(c),
    add: (c) => { if (!cls().includes(c)) el.attrs["class"] = cls().concat([c]).join(" "); },
    remove: (c) => { el.attrs["class"] = cls().filter((x) => x !== c).join(" "); },
    toggle: (c, on) => { const want = on === undefined ? !cls().includes(c) : Boolean(on); if (want) el.classList.add(c); else el.classList.remove(c); return want; }
  };
  el.querySelectorAll = (sel) => descendants(el).filter((d) => matches(d, sel));
  all.push(el);
  n.children.forEach((c) => el.children.push(build(c, el)));
  return el;
}
function descendants(el) { const out = []; (function rec(e) { e.children.forEach((c) => { out.push(c); rec(c); }); })(el); return out; }
function matches(el, sel) {
  const m = sel.match(/^([a-z0-9]+)?((?:\.[\w-]+)*)((?:\[[\w-]+(?:="[^"]*")?\])*)$/);
  if (!m) throw new Error("unsupported selector " + sel);
  if (m[1] && el.tagName !== m[1]) return false;
  const want = (m[2] || "").split(".").filter(Boolean);
  if (!want.every((c) => el.classList.contains(c))) return false;
  for (const a of (m[3] || "").matchAll(/\[([\w-]+)(?:="([^"]*)")?\]/g)) { const v = el.getAttribute(a[1]); if (v === null || (a[2] !== undefined && v !== a[2])) return false; }
  return true;
}
const doc = build(raw, null);
const body = all.find((e) => e.tagName === "body");
const byId = (id) => all.find((e) => e.attrs.id === id) || null;
const document = { body, getElementById: byId, querySelectorAll: (s) => doc.querySelectorAll(s) };
const window = { innerWidth: 1280, innerHeight: 800, matchMedia: () => ({ matches: false }), addEventListener() {} };
const ctx = vm.createContext({ document, window, requestAnimationFrame: () => 0, Object, Boolean, Math, String });
vm.runInContext(fs.readFileSync(jsPath, "utf8"), ctx);
const node = (id) => document.querySelectorAll(".arch-node").find((n) => n.attrs["data-node-id"] === id);
const insp = () => ({ badge: byId("insp-badge").textContent, cls: byId("insp-badge").className, path: byId("insp-path").textContent,
  verify: byId("insp-verify").textContent, bar: byId("inspector-bar").className, barStatus: byId("inspector-bar").getAttribute("data-epistemic") });
const visibleCards = () => document.querySelectorAll(".track-card").filter((c) => !c.hidden).map((c) => c.attrs["data-track-id"]);
const visibleItems = () => document.querySelectorAll(".task-item").filter((i) => !i.hidden && !i.parentNode.parentNode.hidden).map((i) => i.attrs["data-epistemic"]);
const hiddenScenes = () => document.querySelectorAll(".scene-card").filter((s) => s.hidden).map((s) => s.attrs.id);
const statusBtn = (v) => document.querySelectorAll("[data-status-filter]").filter((b) => b.attrs["data-status-filter"] === v);
const chip = (v) => document.querySelectorAll(".track-chip").find((c) => c.attrs["data-track-filter"] === v);
const sceneBtn = (v) => document.querySelectorAll(".scene-btn").find((b) => b.attrs["data-scene-choice"] === v);
const out = { nodes: JSON.parse(JSON.stringify(window.CompliAheadAtlas.NODE_DETAILS)), initialHidden: hiddenScenes(), initialCards: visibleCards() };
node("s3-gate2").fire("click"); out.repoClick = insp();
node("t2-notary").fire("keydown", { key: "Enter" }); out.extKey = insp(); out.extKeyCards = visibleCards();
out.extKeyChip = chip("track-02").getAttribute("aria-pressed");
chip("all").fire("click"); statusBtn("external")[0].fire("click");
out.ext = { items: visibleItems(), hidden: hiddenScenes(), body: body.getAttribute("data-status-view"),
  pressed: statusBtn("external").map((b) => b.getAttribute("aria-pressed")), allPressed: statusBtn("all").map((b) => b.getAttribute("aria-pressed")), bodyPressed: body.getAttribute("aria-pressed"),
  tab: [...new Set(document.querySelectorAll(".arch-node").filter((n) => n.getAttribute("tabindex") === "0").map((n) => n.attrs["data-epistemic"]))] };
statusBtn("repo")[1].fire("click"); out.repo = { items: visibleItems(), hidden: hiddenScenes(), cards: visibleCards(), body: body.getAttribute("data-status-view") };
statusBtn("all")[0].fire("click"); chip("track-04").fire("click"); out.track4 = { cards: visibleCards(), items: visibleItems() };
statusBtn("external")[1].fire("click"); out.track4ext = { cards: visibleCards(), items: visibleItems() };
out.scenes = ["aurora", "tahoe", "midnight", "glacier"].map((v) => { sceneBtn(v).fire("click");
  return [body.getAttribute("data-scene"), sceneBtn(v).getAttribute("aria-pressed"), document.querySelectorAll(".scene-btn").filter((b) => b.getAttribute("aria-pressed") === "true").length]; });
byId("opaque-toggle").fire("click"); out.opaque = body.getAttribute("data-opaque");
process.stdout.write(JSON.stringify(out));
"""


def _run_atlas_vm(tmp_dir: Path) -> dict:
    tree_path = tmp_dir / "atlas_tree.json"
    tree_path.write_text(json.dumps(_parse(ATLAS_HTML).root), encoding="utf-8")
    proc = subprocess.run([NODE, "-e", NODE_HARNESS, str(ATLAS_JS), str(tree_path)], capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != 0:
        raise AssertionError(proc.stderr)
    return json.loads(proc.stdout)


class TestAtlasStaticHygiene(unittest.TestCase):
    def test_owned_files_are_regular_single_link_files(self) -> None:
        for path in OWNED:
            with self.subTest(path=path.name):
                self.assertTrue(path.is_file() and not path.is_symlink())
                self.assertEqual(os.stat(path).st_nlink, 1)

    def test_csp_and_zero_inline_style_or_script(self) -> None:
        for path in HTML_FILES:
            text, tree = path.read_text(encoding="utf-8"), _parse(path)
            with self.subTest(path=path.name):
                csp = [n["attrs"].get("content", "") for n in _walk(tree.root) if n["tag"] == "meta" and n["attrs"].get("http-equiv") == "Content-Security-Policy"]
                self.assertEqual(len(csp), 1)
                self.assertIn("connect-src 'none'", csp[0])
                self.assertIn("script-src 'self'", csp[0])
                self.assertNotIn("<style", text.lower())
                self.assertNotIn("style=", text.lower())
                self.assertEqual(tree.script_bodies, [])
                self.assertTrue(all(n["attrs"].get("src") for n in _walk(tree.root) if n["tag"] == "script"))
        self.assertIn('<script src="architecture_atlas.js"></script>', ATLAS_HTML.read_text(encoding="utf-8"))
        self.assertIn('<script src="decision_studio.js"></script>', STUDIO_HTML.read_text(encoding="utf-8"))

    def test_js_has_no_sinks_or_network_primitives(self) -> None:
        js = ATLAS_JS.read_text(encoding="utf-8")
        for banned in ("inner" + "HTML", ".style.", "fetch(", "XMLHttp" + "Request", "Web" + "Socket", "SIMULATED_DEMO_FALLBACK", "bW9jay", "recognized_transcript", "ev" + "al(", "document.write"):
            with self.subTest(banned=banned):
                self.assertNotIn(banned, js)
        self.assertIn(".hidden = ", js)
        self.assertIn("setAttribute(\"aria-pressed\"", js)

    def test_zero_non_loopback_plaintext_http(self) -> None:
        for path in OWNED:
            with self.subTest(path=path.name):
                self.assertIsNone(PLAINTEXT_RE.search(path.read_text(encoding="utf-8")))

    def test_css_styles_status_badges_and_light_fields(self) -> None:
        css = ATLAS_CSS.read_text(encoding="utf-8")
        for sel in (".gate-repo", ".gate-external", 'body[data-status-view="repo"]', 'body[data-status-view="external"]', '[data-scene="aurora"]', '[data-scene="tahoe"]', '[data-scene="midnight"]', ".insp-verify"):
            with self.subTest(sel=sel):
                self.assertIn(sel, css)


class TestAtlasContent(unittest.TestCase):
    def test_v1_ga_metrics_and_conformity_banner(self) -> None:
        atlas = ATLAS_HTML.read_text(encoding="utf-8")
        both = atlas + ATLAS_JS.read_text(encoding="utf-8")
        for needle in ("55 / 55", "21 / 21", "12 / 12", "REQ-01..REQ-55", "seq_no = 45 -&gt; 46", "21 Ecosystem Surfaces (incl. Grok, Cursor &amp; Windsurf)",
                       "13 Archives", "Conformity: NOT CLAIMED", "FOUNDATION • PHASES 1–26.5", "100% IN-REPO v1 COMPLETE • SEQ 45–46 • 55/55",
                       "CATEGORY B EXTERNAL", "VERIFIED IN REPO", 'data-status-filter="all"', 'data-status-filter="repo"', 'data-status-filter="external"'):
            with self.subTest(needle=needle):
                self.assertIn(needle, atlas)
        for needle in ("55/55", "21/21", "12/12") + MODULE_NAMES:
            with self.subTest(needle=needle):
                self.assertIn(needle, both)
        for stale in ("50/50", "50 / 50", "18 Surfaces", "20/20", "seq_no=44 TTY", "REMAINING FOR v1", "data-tier=", "LANE 1 •", "LANE 4 •"):
            with self.subTest(stale=stale):
                self.assertNotIn(stale, atlas)
        self.assertEqual(atlas.count('class="track-chip'), 7)
        self.assertEqual(atlas.count('data-scene-choice='), 5)

    def test_studio_and_hub_reflect_locked_ballot_and_keep_simulator_contract(self) -> None:
        studio, hub = STUDIO_HTML.read_text(encoding="utf-8"), HUB_HTML.read_text(encoding="utf-8")
        for text, needles in ((studio, ("REQ-48", "1A + 2A + 3A + 4A + Glacier", "seq_no = 45+", "55/55", "21/21", "Conformity: NOT CLAIMED")),
                              (hub, ("REQ-48", "1A + 2A + 3A + 4A + Glacier", "55/55", "21/21", "12/12", "seq_no = 46", 'href="atlas_hub.css"', "Conformity: NOT CLAIMED"))):
            for needle in needles:
                with self.subTest(needle=needle):
                    self.assertIn(needle, text)
        self.assertNotIn("seq_no=39", studio)
        self.assertNotIn("50/50", hub)
        for sid in STUDIO_IDS:
            with self.subTest(sid=sid):
                self.assertEqual(studio.count(f'id="{sid}"'), 1)
        for attr, count in STUDIO_ATTR_COUNTS.items():
            with self.subTest(attr=attr):
                self.assertEqual(len(re.findall(rf'\s{attr}="[^"]*"', studio)), count)


@unittest.skipIf(NODE is None, "node runtime not available")
class TestAtlasNodeVm(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.res = _run_atlas_vm(Path(cls._tmp.name))
        cls.html_nodes = {n["attrs"]["data-node-id"]: n["attrs"].get("data-epistemic") for n in _walk(_parse(ATLAS_HTML).root) if "data-node-id" in n["attrs"]}

    def test_node_details_bijective_with_html_and_status_consistent(self) -> None:
        nodes = self.res["nodes"]
        self.assertEqual(set(nodes), set(self.html_nodes))
        self.assertGreaterEqual(len(nodes), 88)
        for nid, detail in nodes.items():
            with self.subTest(nid=nid):
                self.assertIn(detail["status"], ("repo", "external"))
                self.assertEqual(self.html_nodes[nid], detail["status"])
                self.assertTrue(detail["title"] and detail["paths"] and detail["verify"].startswith("/opt/homebrew/bin/python3 -I -m unittest "))
                self.assertTrue(detail["desc"].startswith("VERIFIED_PRIMARY_FACT" if detail["status"] == "repo" else "CATEGORY B EXTERNAL"))
        self.assertEqual({nid for nid, d in nodes.items() if d["status"] == "external"},
                         {"s1-future", "s1-ext-desktop", "s1-ext-devices", "s1-ext-stores", "s1-ext-pki", "s1-ext-cab", "t2-notary", "t3-lan", "t4-ai", "t5-edge"})

    def test_node_paths_and_verify_targets_exist_on_disk(self) -> None:
        for nid, detail in self.res["nodes"].items():
            for rel in detail["paths"]:
                if rel in SIBLING_WAVE2_PATHS and not WAVE2_MERGED:
                    continue
                with self.subTest(nid=nid, path=rel):
                    target = ROOT / rel
                    self.assertTrue(target.is_dir() if rel.endswith("/") else target.is_file(), rel)
            verify, suites = detail["verify"], sorted(p.name for p in (ROOT / "tests").glob("test_*.py"))
            self.assertNotRegex(verify, r"-m unittest tests/")  # fails to import `tests` under Python 3.15 -I
            self.assertRegex(verify, r"-m unittest discover -s tests (-v|-p '[\w*\[\]-]+\.py')$")
            for pattern in re.findall(r"-p '([^']+)'", verify):
                with self.subTest(nid=nid, pattern=pattern):
                    self.assertTrue(fnmatch.filter(suites, pattern), pattern)

    def test_a_node_verify_command_runs_under_isolated_mode(self) -> None:
        argv = shlex.split(self.res["nodes"]["s5-u8"]["verify"])  # gemini-extension.json node -> test_phase7 suite
        self.assertEqual(argv[:2], ["/opt/homebrew/bin/python3", "-I"])
        if not Path(argv[0]).is_file():
            argv[0] = sys.executable
        proc = subprocess.run(argv, cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        self.assertRegex(proc.stderr, r"Ran [1-9]\d* tests? in ")

    def test_drawer_inspection_and_keyboard_selection(self) -> None:
        repo, ext = self.res["repoClick"], self.res["extKey"]
        self.assertEqual((repo["badge"], repo["barStatus"]), ("VERIFIED IN REPO", "repo"))
        self.assertIn("gate-repo", repo["cls"])
        self.assertEqual(repo["path"], "apps/command_center/ceremony_state.py")
        self.assertTrue(repo["verify"].startswith("$ /opt/homebrew/bin/python3 -I -m unittest "))
        self.assertEqual((ext["badge"], ext["barStatus"]), ("CATEGORY B EXTERNAL", "external"))
        self.assertIn("gate-external", ext["cls"])
        self.assertIn("external-focus", ext["bar"])
        self.assertEqual(ext["path"], "scripts/category_b_desktop_notarize.py")
        self.assertEqual(self.res["extKeyCards"], ["track-02"])
        self.assertEqual(self.res["extKeyChip"], "true")

    def test_status_and_track_filters_combine(self) -> None:
        self.assertEqual(self.res["initialHidden"], [])
        self.assertEqual(len(self.res["initialCards"]), 6)
        ext, repo = self.res["ext"], self.res["repo"]
        self.assertEqual((set(ext["items"]), len(ext["items"]), ext["tab"]), ({"external"}, 5, ["external"]))
        self.assertEqual(ext["hidden"], ["scene-2", "scene-3", "scene-4", "scene-5"])
        self.assertEqual((ext["body"], ext["pressed"], ext["allPressed"], ext["bodyPressed"]), ("external", ["true", "true"], ["false", "false"], None))
        self.assertEqual(set(repo["items"]), {"repo"})
        self.assertEqual(len(repo["items"]), 13)
        self.assertEqual((repo["hidden"], len(repo["cards"]), repo["body"]), ([], 6, "repo"))
        self.assertEqual(self.res["track4"], {"cards": ["track-04"], "items": ["repo", "repo", "external"]})
        self.assertEqual(self.res["track4ext"], {"cards": ["track-04"], "items": ["external"]})

    def test_light_field_wallpaper_switching_and_opaque_glass(self) -> None:
        self.assertEqual(self.res["scenes"], [["aurora", "true", 1], ["tahoe", "true", 1], ["midnight", "true", 1], ["glacier", "true", 1]])
        self.assertEqual(self.res["opaque"], "true")


class TestWave2MergedLiveCounts(unittest.TestCase):
    def test_sibling_paths_and_live_55_12_21_counts(self) -> None:
        if not WAVE2_MERGED:
            self.skipTest("isolated lane5: sibling Wave-2 paths absent; live 55/12/21 counts verified only in the merged seq_no = 46 tree")
        for rel in SIBLING_WAVE2_PATHS:
            with self.subTest(path=rel):
                target = ROOT / rel
                self.assertTrue(target.is_dir() if rel.endswith("/") else target.is_file(), rel)
        reqs = json.loads((ROOT / "governance/REQUIREMENTS_LOCK.json").read_text(encoding="utf-8"))["requirements"]
        self.assertEqual(sorted(r["req_id"] for r in reqs), [f"REQ-{i:02d}" for i in range(1, 56)])
        oracle_text = "".join((ROOT / "standards/acceptance_oracles" / n).read_text(encoding="utf-8") for n in ("oracle_runner.py", "v1_oracles.py"))
        self.assertEqual(len(set(re.findall(r"ORACLE_(\d{2})_", oracle_text))), 12)
        sys.path.insert(0, str(ROOT))
        try:
            from bootstrap.brand_sync import verify_brand_surface_alignment
        finally:
            sys.path.remove(str(ROOT))
        report = verify_brand_surface_alignment(ROOT)
        self.assertTrue(report["aligned"], report.get("mismatches"))
        self.assertEqual(report["checked_count"], 21)
        self.assertIn("derBigInt", (ROOT / "apps/command_center/static/offline_auditor_verifier.js").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
