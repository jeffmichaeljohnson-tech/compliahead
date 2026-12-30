#!/usr/bin/env python3
"""Wave-5 Lane T4: CI `-I` parity fix, cross-OS preflight matrix, release rehearsal flags and MV3 HTTPS origin hardening.

Run: `/opt/homebrew/bin/python3 -I tests/test_v1_w5_lane4_mv3_and_ci_workflows.py -v`. Conformity: NOT CLAIMED.
"""

from __future__ import annotations

import base64, contextlib, io, json, os, re, shlex, shutil, subprocess, sys, tempfile, unittest, zipfile  # noqa: E401
from pathlib import Path

ROOT, sys.dont_write_bytecode = Path(__file__).resolve().parents[1], True  # no __pycache__ residue from this suite
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import category_b_domain_and_store_preflight as pre  # noqa: E402

inferred_anger_or_yelling: bool = False

CI = ROOT / ".github/workflows/compliahead-ci.yml"
RELEASE = ROOT / ".github/workflows/compliahead-release.yml"
EXT = ROOT / "platforms/browser_extension"
NODE = shutil.which("node")
PLAINTEXT = "ht" + "tp://"
OWNED = tuple(f"platforms/browser_extension/{n}" for n in (
    "service_worker.js", "popup.js", "popup.html", "popup.css", "content_mse_canvas_hook.js", "page_mse_canvas_interceptor.js",
    "STORE_SUBMISSION_NOTES.md")) + (".github/workflows/compliahead-ci.yml", ".github/workflows/compliahead-release.yml",
                                    "platforms/claude_marketplace/marketplace.json", "tests/test_v1_w5_lane4_mv3_and_ci_workflows.py")
NODE_CHECKED = tuple(f"platforms/browser_extension/{n}.js" for n in ("service_worker", "popup", "content_mse_canvas_hook", "page_mse_canvas_interceptor")) + \
    tuple(f"platforms/vscode_extension/{n}.js" for n in ("extension", "cli_runner", "webview_provider"))


def _job(text: str, name: str) -> str:
    m = re.search(rf"^  {re.escape(name)}:\n(.*?)(?=^  [a-z0-9-]+:\n|\Z)", text, re.M | re.S)
    if not m:
        raise AssertionError(f"job {name} missing")
    return m.group(1)


def _run_node(script: str) -> subprocess.CompletedProcess[str]:
    eq = 'const eq = (a, b, m) => { if (a !== b) throw new Error(m + ": " + JSON.stringify(a) + " !== " + JSON.stringify(b)); };\n'
    return subprocess.run([str(NODE), "-e", eq + script], cwd=str(EXT), capture_output=True, text=True, timeout=30, check=False)


class TestCiWorkflow(unittest.TestCase):
    text = CI.read_text(encoding="utf-8")

    def _parity_code(self) -> str:
        lines = [ln for ln in self.text.splitlines() if "verify_manifest_parity" in ln and "python -I -c" in ln]
        self.assertEqual(len(lines), 1, lines)
        argv = shlex.split(lines[0].strip())
        self.assertEqual(argv[:3], ["python", "-I", "-c"])
        return argv[3]

    def test_parity_command_exits_zero_under_isolated_mode_and_old_form_fails(self) -> None:
        code = self._parity_code()
        self.assertTrue(code.startswith("import sys; sys.path.insert(0, '.'); "), code)
        ok = subprocess.run([sys.executable, "-I", "-B", "-c", code], cwd=str(ROOT), capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        # Falsifier: the pre-fix form cannot import `platforms` under -I, so this check is able to fail.
        old = code.replace("import sys; sys.path.insert(0, '.'); ", "")
        bad = subprocess.run([sys.executable, "-I", "-B", "-c", old], cwd=str(ROOT), capture_output=True, text=True, timeout=60, check=False)
        self.assertTrue(bad.returncode != 0 and "ModuleNotFoundError" in bad.stderr, bad.stderr)

    def test_checkout_hygiene_actions_and_posix_matrix_steps(self) -> None:
        self.assertEqual((self.text.count("uses: actions/checkout@"), self.text.count("persist-credentials: false")), (3, 3))
        self.assertNotIn("${{ github.event.", self.text)
        self.assertEqual(set(re.findall(r"uses: ([\w./-]+@[0-9a-f]{40})", self.text)), {"actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0"})
        posix = _job(self.text, "sovereign-posix-cleanroom-matrix")
        self.assertIn("os: [ubuntu-latest, macos-latest]", posix)
        for needle in ("python -I scripts/apply_win32_protected_locks.py --dry-run --workspace-root .", "build_browser_mv3_archives(Path('.').resolve(), out_dir)",
                       'node --check "${js}"', "receipts=(governance/audit_logs/*cross_vendor_audit.json)", 'python -I ./nomos intake "${receipt}"', '"${#receipts[@]}" -eq 0', *NODE_CHECKED):
            self.assertIn(needle, posix)  # every receipt present is intaken; none at all fails the job
        self.assertTrue(all((ROOT / rel).is_file() for rel in NODE_CHECKED) and any((ROOT / "governance/audit_logs").glob("*cross_vendor_audit.json")))

    def test_windows_gate_runs_suite_win32_dry_run_and_clean_room(self) -> None:
        win = _job(self.text, "windows-portable-surfaces-gate")
        self.assertIn("runs-on: windows-latest", win)
        for needle in ("python -I -B -m unittest discover -s tests -v", "python -I scripts/apply_win32_protected_locks.py --dry-run --workspace-root .",
                       "python -I ./compliahead clean-room-verify",
                       "sys.path.insert(0, '.'); from platforms.browser_extension.build_manifests import verify_manifest_parity"):
            self.assertIn(needle, win)

    def test_dist_ext_step_code_builds_two_real_mv3_archives(self) -> None:
        bodies = re.findall(r"python -I - <<'PY'\n(.*?)\n *PY\n", _job(self.text, "sovereign-posix-cleanroom-matrix"), re.S)
        self.assertEqual(len(bodies), 1, bodies)
        code = "\n".join(ln.strip() for ln in bodies[0].splitlines())
        self.assertIn("Path('.nomos42_data/dist-ext')", code)
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "fresh" / "dist-ext"  # absent beforehand, as on a fresh runner
            proc = subprocess.run([sys.executable, "-I", "-B", "-"], input=code.replace("Path('.nomos42_data/dist-ext')", f"Path({str(target)!r})"),
                                  cwd=str(ROOT), capture_output=True, text=True, timeout=120, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(len(zips := sorted(target.glob("*-mv3-*.zip"))), 2, zips)
            for zp in zips:
                with zipfile.ZipFile(zp) as zf:  # closed before cleanup: an open handle blocks deletion on Windows
                    names = set(zf.namelist())
                self.assertTrue({"manifest.json", "service_worker.js", "popup.js", "popup.html", "popup.css", "content_mse_canvas_hook.js",
                                 "page_mse_canvas_interceptor.js"} <= names, names)


class TestReleaseWorkflow(unittest.TestCase):
    text = RELEASE.read_text(encoding="utf-8")

    def test_locked_action_set_checkout_hygiene_and_jobs(self) -> None:
        uses = set(re.findall(r"uses: (actions/[a-z-]+@[0-9a-f]{40})", self.text))
        self.assertEqual(len(re.findall(r"uses:\s+\S+", self.text)), len(re.findall(r"uses:\s+[\w./-]+@[0-9a-f]{40}", self.text)))
        self.assertEqual({u.split("@")[0] for u in uses}, {"actions/checkout", "actions/setup-python", "actions/upload-artifact", "actions/download-artifact", "actions/attest-build-provenance"})
        self.assertEqual(self.text.count("uses: actions/checkout@"), self.text.count("persist-credentials: false"))
        self.assertTrue("${{ github.event." not in self.text and "id-token" not in self.text.split("\njobs:\n", 1)[0])
        self.assertTrue(all(_job(self.text, j) for j in ("verify-and-build-distributions", "build-tauri-desktop-bundles", "publish-pypi-oidc", "github-release")))

    def test_preflight_runs_between_dist_and_staging_with_rehearsal_flags(self) -> None:
        build = _job(self.text, "verify-and-build-distributions")
        dist_i, step_i = build.index("python -I ./compliahead dist"), build.index("- name: Store-submission preflight over the 13 built archives")
        stage_i = build.index("- name: Stage distributions")
        self.assertTrue(dist_i < step_i < stage_i, (dist_i, step_i, stage_i))
        step = build[step_i:stage_i]
        self.assertEqual(step.count("category_b_domain_and_store_preflight.py"), 1)
        self.assertIn("python -I scripts/category_b_domain_and_store_preflight.py --dist-dir .nomos42_data/dist --include-applinks", step)
        for needle in ("APPLE_TEAM_ID: ${{ vars.APPLE_TEAM_ID }}", "COMPLIAHEAD_ANDROID_CERT_SHA256: ${{ vars.COMPLIAHEAD_ANDROID_CERT_SHA256 }}",
                       '--apple-team-id "${APPLE_TEAM_ID:-A1B2C3D4E5}"', '"${COMPLIAHEAD_ANDROID_CERT_SHA256:-${REHEARSAL_ANDROID_CERT_SHA256}}"',
                       '"${MCP_ED25519_PUBKEY_B64:-${REHEARSAL_ED25519_PUBKEY_B64}}"', "::notice title=Store preflight rehearsal::",
                       "--plugin-dir platforms/grok_plugin --plugin-dir platforms/cursor_plugin --plugin-dir platforms/windsurf_plugin --plugin-dir platforms/codex_plugin"):
            self.assertIn(needle, step)
    def _rehearsal_values(self) -> tuple[list[str], bytes]:
        certs = re.search(r'REHEARSAL_ANDROID_CERT_SHA256: "([^"]+)"', self.text).group(1).split(",")
        key = base64.b64decode(re.search(r'REHEARSAL_ED25519_PUBKEY_B64: "([^"]+)"', self.text).group(1), validate=True)
        return certs, key

    def test_rehearsal_defaults_are_distinct_well_formed_and_non_zero(self) -> None:
        certs, key = self._rehearsal_values()
        self.assertEqual((len(certs), len(set(certs))), (2, 2))
        for fp in certs:
            self.assertRegex(fp, r"^[0-9A-F]{2}(:[0-9A-F]{2}){31}$")
            self.assertNotEqual(set(fp.replace(":", "")), {"0"})
        joined = ",".join(certs)
        self.assertEqual(pre.verify_android_assetlinks(pre.build_android_assetlinks(joined), joined), [])
        self.assertTrue(len(key) == 32 and any(key) and pre.build_mcp_dns_txt_record(key).startswith("v=MCPv1; k=ed25519; p="))

    def test_preflight_cli_inspects_archives_and_accepts_rehearsal_flags(self) -> None:
        certs, key = self._rehearsal_values()
        argv = ["--include-applinks", "--apple-team-id", "A1B2C3D4E5", "--android-cert-sha256", ",".join(certs),
                "--mcp-ed25519-pubkey-b64", base64.b64encode(key).decode("ascii"), "--plugin-dir", str(ROOT / "platforms/codex_plugin")]
        old_umask, buf = os.umask(0o077), io.StringIO()
        self.addCleanup(os.umask, old_umask)  # pre.main() sets a process-wide umask; restore it afterwards
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(buf):
            code = pre.main(["--dist-dir", tmp, *argv])
        report = json.loads(buf.getvalue())
        # An empty dist must fail: the step genuinely inspects all 13 archives, while every rehearsal flag passes its own check.
        self.assertEqual(code, 1, report)
        self.assertEqual((report["archives_expected"], len(report["failures"]), report["extra_failures"]), (13, 13, {}), report)
        self.assertTrue({"apple_app_site_association", "assetlinks"} <= set(report["written"]), report["written"])
        for name in ("grok_plugin", "cursor_plugin", "windsurf_plugin", "codex_plugin"):
            self.assertEqual(pre.check_plugin_bridge_paths(ROOT / "platforms" / name), [], name)


POPUP_JS = r"""
const PT = "ht" + "tp://", p = require("./popup.js"), P = "Protected / Restricted Tab", I = "Standard Tab (Idle)";
eq(p.detectStudioFromUrl(PT + "app.runwayml.com/gen"), null, "plaintext detect");
for (const [u, want] of [["", P], ["chrome://extensions", P], ["https://app.runwayml.com/gen", "runwayml.com"], [PT + "app.runwayml.com/gen", P],
  ["javascript:alert(1)", P], ["data:text/html,x", P], ["file:///etc/passwd", P], ["not a url", P], ["https://example.org/", I],
  ["https://runwayml.com.attacker.example/", I], ["https://evilrunwayml.com/", I]]) eq(p.classifyTabDisplayLabel(u), want, "label " + u);
eq(p.MAX_RENDERED_RECEIPTS, 25, "cap const");
const mk = () => { const el = { children: [], textContent: "", on: {}, get firstChild() { return this.children[0] || null; },
  appendChild(c) { this.children.push(c); }, removeChild(c) { this.children.splice(this.children.indexOf(c), 1); },
  addEventListener(t, fn) { this.on[t] = fn; }, setAttribute() {}, click() { this.clicked = true; } };
  Object.defineProperty(el, "inner" + "HTML", { set() { throw new Error("markup sink used"); } }); return el; };
const made = [], doc = { createElement: () => { const e = mk(); made.push(e); return e; } }, list = mk(), count = mk();
const recs = Array.from({ length: 100 }, (_, i) => ({ event_type: i === 99 ? "<img src=x onerror=alert(1)>" : "CANVAS_TO_BLOB", studio_domain: "suno.com", sha256_hex: "ab".repeat(32) }));
eq(p.renderReceiptItems(doc, list, count, recs.concat([null, 7, "x"])), 25, "rendered");
eq(list.children.length + ":" + count.textContent, "25:100", "children and count");
eq(list.children[0].textContent.startsWith("<img src=x onerror"), true, "newest first, text only");
p.renderReceiptItems(doc, list, count, "not-an-array"); eq(list.children.length, 1, "empty state");
(async () => {
  const els = {}, store = { nomos42_plane1_receipts: recs.slice(0, 30) };
  globalThis.chrome = { storage: { local: { async get() { return store; }, async set(o) { Object.assign(store, o); } } },
    tabs: { async query() { return [{ url: "https://app.suno.com/x" }]; } } };
  await p.initPopupUi({ ...doc, body: { classList: { toggle: () => true } }, getElementById: (id) => (els[id] = els[id] || mk()) });
  eq(els.detectedStudioHost.textContent + " / " + els.popupStatus.textContent, "suno.com / Showing 25 of 30 local receipts.", "host and status line");
  await els.btnExportReceipts.on.click();
  const a = made.find((e) => e.download);
  eq(String(a.href).startsWith("blob:") && a.clicked && a.download, "compliahead-provenance-receipts.json", "export uses a local blob: link");
  eq(els.popupStatus.textContent, "Exported 30 receipts to a local JSON file.", "export status");
  await els.btnClearReceipts.on.click();
  eq(store.nomos42_plane1_receipts.length + " / " + els.popupStatus.textContent, "0 / Local receipts cleared.", "clear status");
  console.log("POPUP_OK");
})().catch((e) => { console.error(e.stack); process.exit(1); });
"""

SW_JS = r"""
const PT = "ht" + "tp://", sw = require("./service_worker.js"), vm = require("vm"), fs = require("fs");
eq(sw.KNOWN_AI_STUDIO_HOSTS.length, 9, "hosts");
eq(sw.classifyStudioHost(PT + "app.runwayml.com/gen"), "", "plaintext host");
eq(sw.classifyStudioHost("https://app.runwayml.com/gen"), "runwayml.com", "https host");
eq(sw.classifyStudioHost("https://app.runwayml.com/" + "a".repeat(16400)), "", "URL over 16384 chars refused");
const good = { id: "ext", url: "https://app.runwayml.com/gen", origin: "https://app.runwayml.com", tab: { id: 3 } };
const v = sw.validateProvenanceSender(good, "ext");
eq(v.ok && v.tabKey, "runwayml.com:3", "good sender");
const X = "CROSS_EXTENSION_SENDER", U = "UNTRUSTED_STUDIO_ORIGIN";
const bad = [[{ ...good, id: "other-ext" }, X], [{ ...good, id: undefined }, X], [{ ...good, url: PT + "app.runwayml.com/gen" }, U],
  [{ ...good, origin: PT + "app.runwayml.com" }, U], [{ ...good, origin: "https://suno.com" }, U],
  [{ ...good, url: "javascript:alert(1)", origin: undefined }, U], [{ id: "ext", tab: { id: 1, url: "https://app.runwayml.com/" } }, U], [null, "MISSING_SENDER"]];
for (const [s, err] of bad) eq(sw.validateProvenanceSender(s, "ext").error, err, "bad sender " + JSON.stringify(s));
eq(sw.handleProvenanceMessage({ type: "NOMOS42_PLANE1_HASH_RECEIPT", event_type: "CANVAS_TO_BLOB" }, good, "ext", () => {}), false, "retired type ignored");
for (const [item, want] of [[{ url: "blob:https://app.runwayml.com/x" }, "runwayml.com"], [{ finalUrl: "https://cdn.example/f", referrer: "https://suno.com/s" }, "suno.com"],
  [{ url: PT + "suno.com/f" }, ""], [{ url: "blob:" + PT + "suno.com/x" }, ""], [{ url: "https://example.org/f" }, ""], [null, ""]]) eq(sw.classifyDownloadStudio(item), want, "download " + JSON.stringify(item));
(async () => {
  let resp = null, rejected = "";
  const huge ={ type: "COMPLIAHEAD_PROVENANCE_EVENT", event_type: "X".repeat(9000), sha256_hex: "ab".repeat(32) };
  eq(sw.handleProvenanceMessage(huge, good, "ext", (r) => { resp = r; }), false, "oversize returns false"); eq(resp.error, "PAYLOAD_TOO_LARGE", "oversize message");
  for (let i = 0; i < 21; i++) sw.handleProvenanceMessage(huge, { ...good, tab: { id: 9 } }, "ext", (r) => { resp = r; });
  eq(resp.error, "RATE_LIMIT_EXCEEDED", "oversize flood is throttled before serialization");
  sw.handleProvenanceMessage({ type: "COMPLIAHEAD_PROVENANCE_EVENT", event_type: "CANVAS_TO_BLOB" }, { ...good, url: PT + "x.runwayml.com/" }, "ext", (r) => { resp = r; }); eq(resp.error, U, "plaintext sender");
  const okMsg = { type: "COMPLIAHEAD_PROVENANCE_EVENT", event_type: "CANVAS_TO_BLOB", sha256_hex: "AB".repeat(32), byte_length: 5 };
  const okResp = await new Promise((res) => eq(sw.handleProvenanceMessage(okMsg, good, "ext", res), true, "async"));
  eq(okResp.ok && okResp.receipt.studio_domain, "runwayml.com", "accepted");
  await sw.recordShadowProvenanceReceipt({ sha256_hex: "a".repeat(9000) }).catch((e) => { rejected = e.message; }); eq(rejected, "PAYLOAD_TOO_LARGE", "oversize receipt");
  const store = { data: {}, async get(d) { return { ...d, ...this.data }; }, async set(o) { Object.assign(this.data, o); } };
  const r = await sw.recordShadowProvenanceReceipt({ event_type: "y".repeat(500), studio_domain: "suno.com", sha256_hex: "ab".repeat(32), byte_length: 1e300 }, store);
  eq([r.event_type, r.byte_length === Number.MAX_SAFE_INTEGER, store.data.nomos42_plane1_receipts.length].join(), "WEB_MEDIA_CAPTURE,true,1", "fields bounded, stored");
  store.data.nomos42_plane1_receipts = Array.from({ length: 500 }, (_, i) => ({ i }));
  const last = await sw.recordShadowProvenanceReceipt({ studio_domain: "a".repeat(200) }, store), kept = store.data.nomos42_plane1_receipts;
  eq([last.studio_domain.length, kept.length, kept[0].i, kept[499] === last].join(), "128,500,1,true", "fields cut to 128 chars; newest 500 kept");
  for (let i = 0; i < 20; i++) eq(sw.checkSenderRateLimit("hot", 5000), true, "within cap " + i);
  eq([sw.checkSenderRateLimit("hot", 5000), sw.checkSenderRateLimit("hot", 6000)].join(), "false,true", "over cap, then next window");
  for (let i = 0; i < 20; i++) sw.checkSenderRateLimit("old", 7000); eq(sw.checkSenderRateLimit("old", 7000), false, "old limited");
  for (let i = 0; i < 300; i++) sw.checkSenderRateLimit("k" + i, 7000);
  eq(sw.senderBucketCount(), sw.MAX_SENDER_BUCKETS, "bounded at 256");
  eq([sw.checkSenderRateLimit("old", 7000), sw.checkSenderRateLimit("k299", 7000)].join(), "true,true", "oldest evicted, newest kept");
  // The listeners the worker registers with the browser API, loaded in a fresh context with a stub `chrome`.
  const on = {}, saved = { nomos42_plane1_receipts: [] }, add = (k) => ({ addListener: (f) => { on[k] = f; } });
  vm.runInContext(fs.readFileSync("service_worker.js", "utf8"), vm.createContext({ URL, console, chrome: { runtime: { id: "ext", onMessage: add("msg") },
    downloads: { onCreated: add("dl") }, storage: { local: { async get() { return saved; }, async set(o) { Object.assign(saved, o); } } } } }));
  on.msg({ type: "COMPLIAHEAD_PROVENANCE_EVENT" }, { ...good, id: "other" }, (m) => { resp = m; }); eq(resp.error, X, "onMessage listener checks runtime.id");
  on.dl({ url: "blob:https://app.runwayml.com/x", totalBytes: 7 }); on.dl({ url: "https://example.org/f", totalBytes: 9 });
  await new Promise((res) => setTimeout(res, 50));
  eq(JSON.stringify(saved.nomos42_plane1_receipts.map((x) => [x.event_type, x.studio_domain, x.sha256_hex, x.byte_length, Object.keys(x).length])),
    '[["AI_STUDIO_DOWNLOAD_INTERCEPTED","runwayml.com","",7,6]]', "download receipt holds the six metadata fields only");
  console.log("SW_OK");
})().catch((e) => { console.error(e.stack); process.exit(1); });
"""

HOOKS_JS = r"""
const HTTP = "ht" + "tp:", vm = require("vm"), fs = require("fs"), ORIGIN = "https://app.runwayml.com", sha = "cd".repeat(32);
const mkWin = (protocol) => { const w = { listeners: {}, posted: [], location: { protocol, origin: ORIGIN, href: ORIGIN + "/gen?prompt=private-text" } };
  w.addEventListener = (t, fn) => { w.listeners[t] = fn; }; w.postMessage = (m, o) => { w.posted.push([m, o]); }; return w; };
for (const file of ["content_mse_canvas_hook.js", "page_mse_canvas_interceptor.js"]) {
  const ctx = vm.createContext({ console, location: { protocol: "https:", origin: ORIGIN, href: ORIGIN + "/" }, addEventListener() {}, postMessage() {} });
  ctx.window = ctx; const before = new Set(Object.keys(ctx)); vm.runInContext(fs.readFileSync(file, "utf8"), ctx);
  eq(Object.keys(ctx).filter((k) => !before.has(k)).join(","), "", "page globals added by " + file);
}
const sent = []; globalThis.chrome = { runtime: { sendMessage(m) { sent.push(m); return Promise.resolve(); } } };
const hook = require("./content_mse_canvas_hook.js");
eq(hook.installPlane1Hooks(mkWin(HTTP)), false, "plaintext page not hooked");
let t = 10000; const w = mkWin("https:");
eq([hook.installPlane1Hooks(w, { nowFn: () => t }), hook.installPlane1Hooks(w)].join(), "true,false", "https page hooked once");
const fire = (ev) => w.listeners.message(ev), data = { __compliahead_plane1__: true, event_type: "CANVAS_TO_BLOB", sha256_hex: sha, byte_length: 10 };
fire({ source: {}, origin: ORIGIN, data }); eq(sent.length, 0, "foreign source");
fire({ source: w, origin: "https://attacker.example", data }); eq(sent.length, 0, "foreign origin");
fire({ source: w, origin: ORIGIN, data: { ...data, pad: "x".repeat(5000) } }); eq(sent.length, 0, "oversize page message");
fire({ source: w, origin: ORIGIN, data: { ...data, event_type: "EVIL" } }); eq(sent.length, 0, "unknown event");
fire({ source: w, origin: ORIGIN, data }); eq(sent.length, 1, "valid message forwarded");
eq(sent[0].type + " " + sent[0].origin, "COMPLIAHEAD_PROVENANCE_EVENT " + ORIGIN, "type and origin only, no path or query");
eq(JSON.stringify(sent[0]).includes("private-text"), false, "no query leak");
for (let i = 0; i < 20; i++) fire({ source: w, origin: ORIGIN, data });
eq(sent.length, 8, "token bucket spent (10 tokens; 2 spent on rejected trusted messages, 1 on the first valid one)");
t += 1000; fire({ source: w, origin: ORIGIN, data }); eq(sent.length, 9, "bucket refilled");
eq(hook.isTrustedPageMessage({ source: w, origin: ORIGIN }, mkWin(HTTP)), false, "plaintext window"); eq(hook.buildRuntimeReceipt("CANVAS_TO_BLOB", ORIGIN, "zz", 1), null, "bad digest");
eq(hook.MAX_MESSAGE_CHARS, 4096, "bound"); const b = hook.createTokenBucket(2, 1, () => t);
eq([b.tryTake(), b.tryTake(), b.tryTake()].join(), "true,true,false", "bucket");
const page = require("./page_mse_canvas_interceptor.js"), zeroDigest = (n) => require("crypto").createHash("sha256").update(Buffer.alloc(n)).digest("hex");
eq(page.installMainWorldPlane1Interceptor(mkWin(HTTP)), false, "plaintext MAIN world not hooked");
// Digests that never finish must not hold the page's own toBlob callback or convertToBlob promise.
const pw = mkWin("https:"), blob = { size: 4, arrayBuffer() { pw.hashStarted = true; return new Promise(() => {}); } }, appended = [];
pw.HTMLCanvasElement = { prototype: { toBlob(cb) { cb(blob); } } }; pw.OffscreenCanvas = { prototype: { convertToBlob: async () => blob } };
pw.SourceBuffer = { prototype: { appendBuffer(s) { appended.push(s.byteLength); } } };
const api = page.installMainWorldPlane1Interceptor(pw, { nowFn: () => t });
eq([Boolean(api), page.installMainWorldPlane1Interceptor(pw)].join(), "true,false", "MAIN world hooked once");
let got = null; Object.create(pw.HTMLCanvasElement.prototype).toBlob((bl) => { got = bl; });
eq(got === blob && pw.hashStarted === true, true, "page toBlob callback runs before the digest finishes");
(async () => {
  const timeout = new Promise((res) => setTimeout(() => res("timed out"), 500));
  eq(await Promise.race([Object.create(pw.OffscreenCanvas.prototype).convertToBlob(), timeout]), blob, "convertToBlob is not held by the digest");
  const sb = Object.create(pw.SourceBuffer.prototype); sb.appendBuffer(new Uint8Array(70000)); sb.appendBuffer(new Uint8Array(10));
  await new Promise((res) => setTimeout(res, 50));
  const mse = pw.posted.filter(([m]) => m.event_type === "MSE_SOURCEBUFFER_APPEND").map(([m, o]) => [m.sha256_hex === zeroDigest(65536), m.byte_length, o]);
  eq(appended.join() + " " + JSON.stringify(mse), `70000,10 [[true,70000,"${ORIGIN}"]]`, "page appends always run; first 64 KiB of a large one hashed");
  const buf = {}; eq([api.allowSample(buf), api.allowSample(buf), (t += 1000, api.allowSample(buf))].join(), "true,false,true", "per-buffer 1 s interval");
  eq(api.postHashReceipt("CANVAS_TO_BLOB", sha, 3) && pw.posted.at(-1)[1], ORIGIN, "posted with targetOrigin pinned");
  eq(api.postHashReceipt("CANVAS_TO_BLOB", "not-hex", 3), false, "bad digest not posted");
  eq(page.buildPageReceipt("EVIL", sha, 1), null, "unknown event");
  eq(JSON.stringify(page.buildPageReceipt("MSE_SOURCEBUFFER_APPEND", sha, 1)).length <= page.MAX_MESSAGE_CHARS, true, "bounded");
  let allowed = 0; for (let i = 0; i < 15; i++) allowed += api.allowSample(null) ? 1 : 0;
  eq(allowed, 9, "MAIN world token bucket (refilled to 10, 1 spent by the last per-buffer sample)");
  pw.location.protocol = HTTP; eq(api.postHashReceipt("CANVAS_TO_BLOB", sha, 3), false, "plaintext post refused");
  console.log("HOOKS_OK");
})().catch((e) => { console.error(e.stack); process.exit(1); });
"""


@unittest.skipUnless(NODE, "node is not installed")
class TestMv3BehaviourUnderNode(unittest.TestCase):
    def test_popup_service_worker_and_content_hooks_behaviour(self) -> None:
        for name, script, marker in (("popup", POPUP_JS, "POPUP_OK"), ("service_worker", SW_JS, "SW_OK"), ("hooks", HOOKS_JS, "HOOKS_OK")):
            with self.subTest(name):
                proc = _run_node(script)
                self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
                self.assertIn(marker, proc.stdout)

    def test_node_check_passes_on_every_ci_target(self) -> None:
        for rel in NODE_CHECKED:
            proc = subprocess.run([str(NODE), "--check", str(ROOT / rel)], capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(proc.returncode, 0, f"{rel}: {proc.stderr}")


class TestStaticSurfaceHygiene(unittest.TestCase):
    def test_popup_has_no_markup_sinks_inline_code_or_style_writes(self) -> None:
        html = (EXT / "popup.html").read_text(encoding="utf-8")
        for rel in ("popup.html", "popup.js"):
            txt = (EXT / rel).read_text(encoding="utf-8")
            for banned in ("inner" + "HTML", "unsafe-" + "inline", "." + "style" + "."):
                self.assertNotIn(banned, txt, rel)
        self.assertEqual(re.findall(r"<script(?![^>]*\bsrc=)[^>]*>", html), [])
        self.assertNotRegex(html, r"\sstyle\s*=|<style")
        self.assertRegex(html, r'id="popupStatus"[^>]*aria-live="polite"')
        self.assertIn('id="localOnlyBadge"', html)
        self.assertIn('<link rel="stylesheet" href="popup.css" />', html)
        css = (EXT / "popup.css").read_text(encoding="utf-8")
        self.assertNotRegex((EXT / "content_mse_canvas_hook.js").read_text(encoding="utf-8"), r"\.prototype\.\w+\s*=")  # MAIN world hooks only
        self.assertTrue(".local-only-badge" in css and ".status-line" in css)

    def test_owned_files_are_regular_single_link_and_free_of_plaintext_remote_urls(self) -> None:
        remote = re.compile(re.escape(PLAINTEXT) + r"(?!localhost[:/]|127\.0\.0\.1[:/])")
        for rel in OWNED:
            path = ROOT / rel
            self.assertFalse(path.is_symlink(), rel)
            self.assertEqual(path.stat().st_nlink, 1, rel)
            self.assertIsNone(remote.search(path.read_text(encoding="utf-8")), rel)
        self.assertLessEqual(len(Path(__file__).read_text(encoding="utf-8").splitlines()), 380)

    def test_marketplace_brand_fields_and_studio_lists_stay_aligned(self) -> None:
        d = json.loads((ROOT / "platforms/claude_marketplace/marketplace.json").read_text(encoding="utf-8"))
        plugin = d["plugins"][0]
        self.assertEqual((plugin["name"], plugin["version"], plugin["source"]), ("compliahead", "23.16.2", "./"))
        # `claude plugin validate` flags `categories` as unknown and asks for a marketplace description (measured 2026-11-01).
        self.assertTrue("CompliAhead" in plugin["description"] and "description" in d and "categories" not in plugin and plugin["tags"])
        chk = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "bootstrap/brand_sync.py"), "--check"], cwd=str(ROOT),
                             capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(chk.returncode, 0, chk.stdout + chk.stderr)
        manifest = json.loads((EXT / "manifest.chrome.json").read_text(encoding="utf-8"))
        hosts = {m.split("//", 1)[1].split("/", 1)[0].removeprefix("*.") for m in manifest["content_scripts"][0]["matches"]}
        for rel, const in (("service_worker.js", "KNOWN_AI_STUDIO_HOSTS"), ("popup.js", "STUDIO_DOMAINS")):
            block = re.search(rf"const {const} = \[(.*?)\];", (EXT / rel).read_text(encoding="utf-8"), re.S).group(1)
            self.assertEqual(set(re.findall(r'"([a-z0-9.-]+)"', block)), hosts, rel)
        notes = (EXT / "STORE_SUBMISSION_NOTES.md").read_text(encoding="utf-8")
        for needle in ("Conformity: NOT CLAIMED", "zero telemetry", "connect-src 'none'", "4096", "8192", "256", "event.source === window"):
            self.assertIn(needle, notes)

    def test_root_plugin_matches_the_marketplace_and_its_server_starts_as_configured(self) -> None:
        mkt, wired = (ROOT / "platforms/claude_marketplace/marketplace.json").read_bytes(), ROOT / ".claude-plugin/marketplace.json"
        mkt_doc, sub_doc = json.loads(mkt), pre.build_claude_marketplace_submission_manifest(ROOT)
        self.assertEqual((mkt_doc["plugins"][0]["name"], sub_doc["plugins"][0]["source"]), ("compliahead", {"source": "github", "repo": "jeffmichaeljohnson-tech/compliahead"}))
        rels = (".claude-plugin/plugin.json", ".mcp.json")
        if not (wired.is_file() and wired.read_bytes() == mkt):  # pre-wiring stage: .claude-plugin/ and .mcp.json stay WORM-protected until seal 3
            self.assertEqual((ROOT / "patches/staged/claude_marketplace_v23.json").read_bytes(), mkt)
            rels = ("patches/staged/claude_plugin_v23.json", "patches/staged/mcp_root_v23.json")
        plugin, mcp = (json.loads((ROOT / r).read_text(encoding="utf-8")) for r in rels)
        self.assertEqual((plugin["name"], plugin["version"], plugin["description"]), ("compliahead", "23.16.2", mkt_doc["plugins"][0]["description"]))
        self.assertEqual(server := mcp["mcpServers"]["compliahead"], {"command": "python3", "args": ["-I", "mcp/compliahead_mcp_server.py"], "env": {"PYTHONSAFEPATH": "1", "PYTHONNOUSERSITE": "1"}})
        argv = [sys.executable, "-B", *(str(ROOT / a) if a.endswith(".py") else a for a in server["args"])]  # relative to the project root
        with tempfile.TemporaryDirectory() as cwd:
            out = subprocess.run(argv, input='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n', cwd=cwd, capture_output=True,
                                 env={"PYTHONSAFEPATH": "1", "PYTHONNOUSERSITE": "1", "PATH": os.environ.get("PATH", "")}, text=True, timeout=60, check=False)
        info = json.loads(out.stdout or "{}").get("result", {}).get("serverInfo", {})
        self.assertEqual((info.get("name"), info.get("version")), ("compliahead", "23.16.2"), out.stderr)


if __name__ == "__main__":
    unittest.main()
