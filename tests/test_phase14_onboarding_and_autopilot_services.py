#!/opt/homebrew/bin/python3 -I
"""
Phase 14 Regression Suite (`REQ-44`):
Verifies the concise 5-Slide Onboarding Deck, Persistent 24/7 OS Background Service Installer,
Multi-Core Real-Time Audit Organizer, Auditor-Ready ZIP Export, and OpenAI Codex Plugin Bridge.
"""

from __future__ import annotations

import io
import json
import plistlib
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.autopilot.binder_organizer import get_or_create_background_worker
from apps.autopilot.os_service import cli_run_autopilot, render_os_service_manifests
from apps.command_center.server import CommandCenterStudio
from readiness.verifier import ast_anti_stub_violations


class TestPhase14OnboardingAndAutopilotServices(unittest.TestCase):
    def test_01_five_slide_onboarding_ui_concise_csp_and_codex_plugin_bundle(self) -> None:
        for rel in (
            "apps/autopilot/__init__.py",
            "apps/autopilot/os_service.py",
            "apps/autopilot/binder_organizer.py",
            "apps/command_center/onboarding_routes.py",
        ):
            p = ROOT / rel
            self.assertTrue(p.is_file(), f"Missing {rel}")
            self.assertEqual(ast_anti_stub_violations(p), [], f"Stub violation in {rel}")
            self.assertLessEqual(len(p.read_text(encoding="utf-8").splitlines()), 380)

        studio = CommandCenterStudio(workspace_root=ROOT)
        for route in ("/", "/onboarding", "/static/onboarding.js"):
            sc, hdrs, body = studio.dispatch_request("GET", route, {"Host": "127.0.0.1:8432"})
            self.assertEqual(sc, 200)
            self.assertNotIn("unsafe-inline", hdrs.get("Content-Security-Policy", ""))
            self.assertGreater(len(body), 200)

        index_html = (ROOT / "apps/command_center/static/index.html").read_text(encoding="utf-8")
        onboarding_js = (ROOT / "apps/command_center/static/onboarding.js").read_text(encoding="utf-8")
        for slide_idx in range(1, 7):
            self.assertIn(f'id="onboard-slide-{slide_idx}"', index_html)
        self.assertIn("Jeffrey Michael Johnson", index_html)
        self.assertIn("Privacy_AllFiles", index_html)
        self.assertIn("Touch ID, Face ID, or Passkey", index_html)
        self.assertNotIn("[INSTALL SIZE]", index_html)
        self.assertNotIn("[3]", index_html)
        self.assertNotIn("[3]", onboarding_js)
        self.assertNotIn('style="', index_html)
        self.assertNotIn("<style", index_html.lower())
        self.assertNotIn(".style.", onboarding_js)
        self.assertNotIn("inner" + "HTML", onboarding_js)

        codex_plugin = json.loads((ROOT / "platforms/codex_plugin/.codex-plugin/plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(codex_plugin["name"], "compliahead-autopilot")
        self.assertTrue((ROOT / "platforms/codex_plugin/.mcp.json").is_file())
        self.assertTrue((ROOT / "platforms/codex_plugin/skills/activate-24x7-autopilot/SKILL.md").is_file())

    def test_02_persistent_os_services_install_live_organizer_autofix_and_auditor_zip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            for rel in ("governance/CORE-VALUES-MASTER.md", "governance/AIMS_AND_GDPR_CHARTER.json", "standards/domain_rules.json"):
                dst = ws / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes((ROOT / rel).read_bytes())

            manifests = render_os_service_manifests(ws, cpu_mode="all_cores", watch_scope="all_files")
            plist_data = plistlib.loads(manifests["macos_launchagent_plist"].encode("utf-8"))
            self.assertEqual(plist_data["Label"], "org.compliahead.autopilot")
            self.assertTrue(plist_data["RunAtLoad"])
            self.assertTrue(plist_data["KeepAlive"])
            self.assertIn("Restart=on-failure", manifests["linux_systemd_unit"])
            self.assertIn("LogonTrigger", manifests["windows_task_xml"])

            studio = CommandCenterStudio(workspace_root=ws, origin="http://localhost:8432")
            hdrs_get = {"Host": "localhost:8432"}
            hdrs_post = {
                "Host": "localhost:8432",
                "Origin": "http://localhost:8432",
                "X-CompliAhead-CSRF": studio.csrf_token,
            }

            # Missing CSRF must fail closed with 403
            sc_no_csrf, _, _ = studio.dispatch_request(
                "POST",
                "/api/autopilot/onboard-install",
                {"Host": "localhost:8432", "Origin": "http://localhost:8432"},
                b'{"dry_os_register":true}',
            )
            self.assertEqual(sc_no_csrf, 403)

            # Invalid cpu_mode or watch_scope returns 400
            sc_bad_cpu, _, _ = studio.dispatch_request(
                "POST",
                "/api/autopilot/onboard-install",
                hdrs_post,
                b'{"cpu_mode":"overclock_invalid","dry_os_register":true}',
            )
            self.assertEqual(sc_bad_cpu, 400)

            # Full onboarding install + multi-core binder synthesis + worker startup
            install_body = json.dumps(
                {
                    "scale": "startup",
                    "surface": "code_agents",
                    "regions": ["us", "eu", "global"],
                    "watch_scope": "all_files",
                    "cloud_scopes": ["github_readonly_pr", "cloud_infra_readonly", "openai_zk_sync"],
                    "always_on": True,
                    "cpu_mode": "all_cores",
                    "core_values_mode": "founder_default",
                    "dry_os_register": True,
                }
            ).encode("utf-8")
            sc_inst, _, raw_inst = studio.dispatch_request("POST", "/api/autopilot/onboard-install", hdrs_post, install_body)
            self.assertEqual(sc_inst, 200)
            inst_data = json.loads(raw_inst)
            self.assertTrue(inst_data["service"]["installed"])
            self.assertTrue(inst_data["worker"]["worker_running"])
            self.assertEqual(len(inst_data["organizer"]["binder_deliverables"]), 5)
            self.assertEqual(len(inst_data["organizer"]["staged_fixes"]), 4)

            # Apply all staged auto-fixes
            sc_fix, _, raw_fix = studio.dispatch_request("POST", "/api/autopilot/apply-fixes", hdrs_post, b"{}")
            self.assertEqual(sc_fix, 200)
            fix_data = json.loads(raw_fix)
            self.assertEqual(fix_data["applied_count"], 4)
            self.assertTrue(all(f["applied"] for f in fix_data["organizer"]["staged_fixes"]))

            # Download real Auditor-Ready ZIP
            sc_zip, zip_hdrs, zip_bytes = studio.dispatch_request("GET", "/api/autopilot/binder.zip", hdrs_get)
            self.assertEqual(sc_zip, 200)
            self.assertEqual(zip_hdrs["Content-Type"], "application/zip")
            with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
                names = set(zf.namelist())
                self.assertIn("MANIFEST_SHA256.json", names)
                self.assertIn("audit_binder/01_AI_SYSTEM_INVENTORY_AND_GDPR_ROPA.json", names)
                self.assertIn("audit_binder/03_ISO_42001_SOA_AND_READINESS.json", names)
                self.assertIn("auto_fixes/001_enable_rls_and_worm.sql", names)

            # Toggle persistent service off cleanly via terminate_worker
            sc_off, _, raw_off = studio.dispatch_request(
                "POST",
                "/api/autopilot/service-toggle",
                hdrs_post,
                b'{"enable":false,"dry_os_register":true}',
            )
            self.assertEqual(sc_off, 200)
            off_data = json.loads(raw_off)
            self.assertFalse(off_data["service"]["installed"])
            self.assertFalse(off_data["worker"]["worker_running"])

            # Verify always_on=False ('Set up later' on Slide 4) builds full binder without installing daemon
            (ws / "src").mkdir(exist_ok=True)
            manual_body = json.dumps(
                {
                    "scale": "solo",
                    "regions": ["us", "eu"],
                    "watch_scope": "workspace_only",
                    "selected_folders": ["src/", "governance/"],
                    "cloud_scopes": ["openai_zk_sync"],
                    "always_on": False,
                    "cpu_mode": "balanced",
                    "auto_stage_fixes": False,
                    "core_values_mode": "statutory_floor_only",
                    "dry_os_register": True,
                }
            ).encode("utf-8")
            sc_man, _, raw_man = studio.dispatch_request("POST", "/api/autopilot/onboard-install", hdrs_post, manual_body)
            self.assertEqual(sc_man, 200)
            man_data = json.loads(raw_man)
            self.assertFalse(man_data["service"]["installed"])
            self.assertFalse(man_data["worker"]["worker_running"])
            self.assertEqual(len(man_data["organizer"]["binder_deliverables"]), 5)

            # CLI autopilot install --dry-os smoke check
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_run_autopilot(["install", "--workspace", str(ws), "--dry-os"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(buf.getvalue())["service"]["installed"])
            get_or_create_background_worker(ws, auto_start=False).terminate_worker()

    def test_03_onboarding_js_dom_pill_selection_and_slide_navigation(self) -> None:
        node_bin = shutil.which("node") or "/opt/homebrew/bin/node"
        if not Path(node_bin).is_file():
            self.skipTest("node is required")
        js_path = ROOT / "apps/command_center/static/onboarding.js"
        harness = r"""
const fs = require("fs");
const vm = require("vm");
const code = fs.readFileSync(process.argv[1], "utf8");

function makeClassList(initial) {
  const set = new Set((initial || "").split(/\s+/).filter(Boolean));
  return {
    add: (...c) => c.forEach((x) => set.add(x)),
    remove: (...c) => c.forEach((x) => set.delete(x)),
    contains: (x) => set.has(x),
    toggle: (x, force) => {
      const next = force !== undefined ? Boolean(force) : !set.has(x);
      if (next) set.add(x); else set.delete(x);
      return next;
    },
    toArray: () => Array.from(set),
  };
}

function el(tag, attrs = {}, parent = null) {
  const node = {
    nodeType: 1,
    tagName: tag.toUpperCase(),
    id: attrs.id || "",
    value: attrs.value || "",
    checked: Boolean(attrs.checked),
    textContent: attrs.text || "",
    attrs: Object.assign({}, attrs),
    classList: makeClassList(attrs.cls || ""),
    parentElement: parent,
    children: [],
    firstChild: null,
    appendChild(ch) { ch.parentElement = node; node.children.push(ch); node.firstChild = node.children[0] || null; return ch; },
    removeChild(ch) { node.children = node.children.filter((x) => x !== ch); node.firstChild = node.children[0] || null; },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(node.attrs, k) ? String(node.attrs[k]) : null; },
    setAttribute(k, v) { node.attrs[k] = String(v); },
    matches(sel) {
      if (sel.startsWith("#")) return node.id === sel.slice(1);
      if (sel === ".onboard-slide") return node.classList.contains("onboard-slide");
      if (sel === ".choice-pill") return node.classList.contains("choice-pill");
      if (sel === ".onb-cv-chk") return node.classList.contains("onb-cv-chk");
      if (sel === ".toggle-pill-state") return node.classList.contains("toggle-pill-state");
      if (sel === "[data-choice-group] .choice-pill") {
        return node.classList.contains("choice-pill") && Boolean(node.parentElement && node.parentElement.getAttribute("data-choice-group"));
      }
      const m = sel.match(/^\[([a-z0-9-]+)\]$/i);
      if (m) return node.getAttribute(m[1]) !== null;
      return false;
    },
    closest(sel) {
      let cur = node;
      while (cur) { if (cur.matches(sel)) return cur; cur = cur.parentElement; }
      return null;
    },
    querySelectorAll(sel) {
      const out = [];
      function walk(n) { n.children.forEach((c) => { if (c.matches(sel)) out.push(c); walk(c); }); }
      walk(node);
      return out;
    },
    querySelector(sel) { return node.querySelectorAll(sel)[0] || null; },
  };
  return node;
}

const root = el("body");
const vOnb = root.appendChild(el("section", { id: "view-onboarding", cls: "onboarding-stage" }));
const vOrg = root.appendChild(el("section", { id: "view-organizer", cls: "organizer-wrap is-hidden" }));
const vAdv = root.appendChild(el("div", { id: "view-advanced-studio", cls: "app-layout is-hidden" }));
root.appendChild(el("button", { id: "btn-view-onboarding", cls: "view-switch-btn active" }));
root.appendChild(el("button", { id: "btn-view-organizer", cls: "view-switch-btn" }));
root.appendChild(el("button", { id: "btn-view-advanced", cls: "view-switch-btn" }));

const slides = {};
for (let i = 1; i <= 5; i++) {
  vOnb.appendChild(el("button", { cls: i === 1 ? "step-dot-btn active" : "step-dot-btn", "data-slide-jump": String(i) }));
  slides[i] = vOnb.appendChild(el("div", { id: "onboard-slide-" + i, cls: i === 1 ? "onboard-slide active" : "onboard-slide", "data-slide": String(i) }));
}
const grpScale = slides[1].appendChild(el("div", { "data-choice-group": "scale" }));
const pillSolo = grpScale.appendChild(el("button", { cls: "choice-pill", "data-val": "solo", "aria-pressed": "false" }));
const pillStartup = grpScale.appendChild(el("button", { cls: "choice-pill selected", "data-val": "startup", "aria-pressed": "true" }));
const grpSurf = slides[1].appendChild(el("div", { "data-choice-group": "surface" }));
const pillCode = grpSurf.appendChild(el("button", { cls: "choice-pill selected", "data-val": "code_agents", "aria-pressed": "true" }));
const pillMedia = grpSurf.appendChild(el("button", { cls: "choice-pill", "data-val": "media_voice", "aria-pressed": "false" }));
const regUs = slides[1].appendChild(el("button", { cls: "choice-pill selected", "data-region": "us", "aria-pressed": "true" }));
const regEu = slides[1].appendChild(el("button", { cls: "choice-pill selected", "data-region": "eu", "aria-pressed": "true" }));
const summaryEl = slides[1].appendChild(el("span", { id: "slide1-selection-summary" }));
const btnNext2 = slides[1].appendChild(el("button", { id: "btn-slide1-next", "data-slide-next": "2" }));
const btnNext3 = slides[2].appendChild(el("button", { "data-slide-next": "3" }));
const btnFinish = slides[5].appendChild(el("button", { id: "btn-finish-onboarding" }));

const listeners = {};
const doc = {
  readyState: "complete",
  getElementById(id) { return root.querySelector("#" + id); },
  querySelectorAll(sel) { return root.querySelectorAll(sel); },
  addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
};

let lastPosted = null;
const ctx = {
  window: { location: { search: "" }, scrollTo() {} },
  document: doc,
  URLSearchParams,
  fetch: async (url, opts) => {
    if (opts && opts.method === "POST") lastPosted = JSON.parse(opts.body);
    return {
      status: 200,
      json: async () => ({
        csrf_token: "tok123",
        host: { cpu_cores_total: 8, cpu_cores_balanced: 4 },
        can_start_scan: false,
        service: { watch_scope: "all_files", installed: true, allocated_cpu_cores: 8, cloud_scopes: ["openai_zk_sync"] },
        worker: { worker_running: true, pid: 4242 },
        organizer: { status: "SCAN_COMPLETE", binder_deliverables: [], staged_fixes: [] },
      }),
    };
  },
};
vm.runInNewContext(code, ctx);

async function click(target) {
  for (const fn of (listeners.click || [])) {
    await fn({ target, preventDefault() {} });
  }
}

(async () => {
  await new Promise(setImmediate);
  await click(pillSolo);
  await click(pillMedia);
  await click(regEu);
  await click(btnNext2);
  const afterSlide2 = slides[2].classList.contains("active") && !slides[1].classList.contains("active");
  await click(btnNext3);
  const afterSlide3 = slides[3].classList.contains("active") && !slides[2].classList.contains("active");
  await click(btnFinish);
  console.log(JSON.stringify({
    soloSelected: pillSolo.classList.contains("selected") && !pillStartup.classList.contains("selected"),
    soloAria: pillSolo.getAttribute("aria-pressed"),
    mediaSelected: pillMedia.classList.contains("selected") && !pillCode.classList.contains("selected"),
    euToggledOff: !regEu.classList.contains("selected") && regUs.classList.contains("selected"),
    summaryText: summaryEl.textContent,
    afterSlide2,
    afterSlide3,
    organizerShown: !vOrg.classList.contains("is-hidden") && vOnb.classList.contains("is-hidden"),
    postedScale: lastPosted && lastPosted.scale,
    postedSurface: lastPosted && lastPosted.surface,
  }));
})();
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            res = subprocess.run(
                [str(node_bin), "-e", harness, str(js_path)],
                cwd=tmpdir,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=10,
                check=True,
            )
        out = json.loads(res.stdout.strip())
        self.assertTrue(out["soloSelected"])
        self.assertEqual(out["soloAria"], "true")
        self.assertTrue(out["mediaSelected"])
        self.assertTrue(out["euToggledOff"])
        self.assertIn("Solo / Indie", out["summaryText"])
        self.assertIn("Media & Voice", out["summaryText"])
        self.assertTrue(out["afterSlide2"])
        self.assertTrue(out["afterSlide3"])
        self.assertTrue(out["organizerShown"])
        self.assertEqual(out["postedScale"], "solo")
        self.assertEqual(out["postedSurface"], "media_voice")

    def test_04_obsidian_lime_six_slide_card_flow_and_custom_folders(self) -> None:
        node_bin = shutil.which("node") or "/opt/homebrew/bin/node"
        if not Path(node_bin).is_file():
            self.skipTest("node is required")
        js_path = ROOT / "apps/command_center/static/onboarding.js"
        harness = r"""
const fs = require("fs");
const vm = require("vm");
const code = fs.readFileSync(process.argv[1], "utf8");

function makeClassList(initial) {
  const set = new Set((initial || "").split(/\s+/).filter(Boolean));
  return {
    add: (...c) => c.forEach((x) => set.add(x)),
    remove: (...c) => c.forEach((x) => set.delete(x)),
    contains: (x) => set.has(x),
    toggle: (x, force) => {
      const next = force !== undefined ? Boolean(force) : !set.has(x);
      if (next) set.add(x); else set.delete(x);
      return next;
    },
  };
}

function el(tag, attrs = {}) {
  const cl = makeClassList(attrs.cls || "");
  const node = {
    nodeType: 1,
    tagName: tag.toUpperCase(),
    id: attrs.id || "",
    disabled: Boolean(attrs.disabled),
    textContent: attrs.text || "",
    attrs: Object.assign({}, attrs),
    classList: cl,
    get className() { return attrs.cls || ""; },
    set className(v) { attrs.cls = String(v); },
    parentElement: null,
    children: [],
    firstChild: null,
    appendChild(ch) { ch.parentElement = node; node.children.push(ch); node.firstChild = node.children[0] || null; return ch; },
    removeChild(ch) { node.children = node.children.filter((x) => x !== ch); node.firstChild = node.children[0] || null; },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(node.attrs, k) ? String(node.attrs[k]) : null; },
    setAttribute(k, v) { node.attrs[k] = String(v); },
    matches(sel) {
      if (sel.startsWith("#")) return node.id === sel.slice(1);
      if (sel.startsWith(".")) return node.classList.contains(sel.slice(1));
      if (sel === "[data-choice-group] .choice-pill") {
        return node.classList.contains("choice-pill") && Boolean(node.parentElement && node.parentElement.getAttribute("data-choice-group"));
      }
      const m = sel.match(/^\[([a-z0-9-]+)\]$/i);
      if (m) return node.getAttribute(m[1]) !== null;
      return false;
    },
    closest(sel) {
      let cur = node;
      while (cur) { if (cur.matches(sel)) return cur; cur = cur.parentElement; }
      return null;
    },
    querySelectorAll(sel) {
      const out = [];
      function walk(n) { n.children.forEach((c) => { if (c.matches(sel)) out.push(c); walk(c); }); }
      walk(node);
      return out;
    },
    querySelector(sel) { return node.querySelectorAll(sel)[0] || null; },
  };
  return node;
}

const root = el("body");
const vOnb = root.appendChild(el("section", { id: "view-onboarding" }));
const vOrg = root.appendChild(el("section", { id: "view-organizer", cls: "is-hidden" }));
for (let i = 1; i <= 6; i++) {
  vOnb.appendChild(el("div", { id: "onboard-slide-" + i, cls: i === 1 ? "onboard-slide active" : "onboard-slide", "data-slide": String(i) }));
}
for (let i = 1; i <= 5; i++) {
  vOnb.appendChild(el("button", { cls: "ca-seg-btn", "data-slide-jump": String(i) }));
}
const jumpScope = vOnb.querySelectorAll("[data-slide-jump]")[1];
const backBtn = vOnb.appendChild(el("button", { id: "btn-card-back", cls: "is-hidden" }));
const stepCnt = vOnb.appendChild(el("span", { id: "ca-step-counter", text: "1 / 5" }));
const prevPill = vOnb.appendChild(el("span", { id: "ca-preview-pill", cls: "is-hidden" }));
const secBtn = vOnb.appendChild(el("button", { id: "btn-card-secondary", cls: "is-hidden" }));
const primBtn = vOnb.appendChild(el("button", { id: "btn-card-primary" }));
const primLbl = primBtn.appendChild(el("span", { id: "ca-primary-label", text: "Continue" }));

const scopeLbl = vOnb.appendChild(el("span", { id: "ca-scope-label", text: "All project files" }));
const scopeAct = vOnb.appendChild(el("span", { id: "ca-scope-action-text", text: "Choose folders" }));
const scopeToggle = vOnb.appendChild(el("button", { id: "btn-toggle-scope" }));
const drawer = vOnb.appendChild(el("div", { id: "ca-custom-folders-panel", cls: "is-hidden" }));
const chipSrc = drawer.appendChild(el("button", { cls: "ca-folder-chip selected", "data-folder-chip": "src/" }));
const chipGov = drawer.appendChild(el("button", { cls: "ca-folder-chip selected", "data-folder-chip": "governance/" }));
const chipMod = drawer.appendChild(el("button", { cls: "ca-folder-chip selected", "data-folder-chip": "models/" }));

const ghBtn = vOnb.appendChild(el("button", { cls: "ca-conn-btn", "data-cloud-scope": "github_readonly_pr" }));
ghBtn.appendChild(el("span", { cls: "toggle-pill-state", text: "Include" }));
const oaiBtn = vOnb.appendChild(el("button", { cls: "ca-conn-btn", "data-cloud-scope": "openai_zk_sync" }));
oaiBtn.appendChild(el("span", { cls: "toggle-pill-state", text: "Include" }));

const alwaysOnBtn = vOnb.appendChild(el("button", { id: "btn-toggle-always-on" }));
const compTxt = vOnb.appendChild(el("span", { id: "ca-companion-text" }));
const openBinderS6 = vOnb.appendChild(el("button", { id: "btn-slide6-open-binder", disabled: true }));
const scanStatus = vOnb.appendChild(el("span", { id: "ca-backoffice-sub" }));
const binder = vOnb.appendChild(el("ul", { id: "ca-binder-ul" }));
const sbomRow = binder.appendChild(el("li", { "data-binder-doc": "sbom" }));
const sbomState = sbomRow.appendChild(el("span", { cls: "ca-binder-state" }));
const isoRow = binder.appendChild(el("li", { "data-binder-doc": "iso" }));

const listeners = {};
let posted = null;
let finishInitialStatus;
let statusReads = 0;
const delayedStatus = new Promise((resolve) => { finishInitialStatus = resolve; });
const reports = [
  { filename: "02_AI_SBOM_SPDX3.json" },
  { filename: "03_ISO_42001_SOA_AND_READINESS.json" },
];
function response(data) {
  return { status: 200, json: async () => data };
}
const ctx = {
  window: { location: { search: "" }, scrollTo() {} },
  document: {
    readyState: "complete",
    getElementById(id) { return root.querySelector("#" + id); },
    querySelectorAll(sel) { return root.querySelectorAll(sel); },
    addEventListener(t, fn) { (listeners[t] = listeners[t] || []).push(fn); },
  },
  URLSearchParams,
  fetch: async (url, opts) => {
    if (url === "/api/bootstrap-meta") return response({ csrf_token: "t" });
    if (url === "/api/autopilot/status") return statusReads++ ? delayedStatus : response({
      can_start_scan: true, service: {watch_scope: "all_files"},
      organizer: {status: "WAITING_FOR_SCAN"},
      onboarding_state: {watch_scope: "all_files", selected_folders: ["src/", "governance/", "models/"]},
    });
    if (url !== "/api/autopilot/onboard-install" || opts.method !== "POST") {
      throw new Error("Unexpected fetch: " + url);
    }
    posted = JSON.parse(opts.body);
    const hasFolders = posted.selected_folders.length > 0;
    return response({
      service: { installed: false, watch_scope: posted.watch_scope, selected_folders: posted.selected_folders },
      worker: { worker_running: false },
      organizer: { status: hasFolders ? "PARTIAL" : "NO_FOLDERS", binder_deliverables: hasFolders ? reports : [] },
    });
  },
};
vm.runInNewContext(code, ctx);
async function click(target) {
  for (const fn of (listeners.click || [])) await fn({ target, preventDefault() {} });
}

(async () => {
  await new Promise(setImmediate);
  ctx.window.CompliAheadOnboarding.refreshStatus();
  await new Promise(setImmediate);
  if (statusReads !== 2) throw new Error("Missing delayed refresh");
  await click(primBtn); // 1 -> 2
  const s2Label = primLbl.textContent;
  await click(scopeToggle); // switch to custom folders
  const folder3Text = scopeLbl.textContent;
  await click(chipMod); // uncheck 1 folder -> 2 folders selected
  const folder2Text = scopeLbl.textContent;
  await click(primBtn); // 2 -> 3
  const s3Sec = secBtn.textContent;
  const defaultCloud = [ghBtn, oaiBtn].map((btn) => btn.getAttribute("aria-pressed"));
  await click(ghBtn);
  const selectedCloud = ghBtn.getAttribute("aria-pressed");
  await click(secBtn); // Skip optional on Slide 3 -> Slide 4
  const s4Sec = secBtn.textContent;
  const defaultAlwaysOn = alwaysOnBtn.getAttribute("aria-checked");
  await click(secBtn); // Set up later on Slide 4 -> Slide 5 (always_on=false)
  const s5Label = primLbl.textContent;
  await click(primBtn); // Start first scan -> Slide 6 + onboard-install POST
  const s6PreviewVisible = !prevPill.classList.contains("is-hidden") && stepCnt.classList.contains("is-hidden");
  const s6Companion = compTxt.textContent;
  const s6BinderUnlocked = !openBinderS6.disabled;
  const s6ScanStatus = scanStatus.textContent;
  const s6ReportState = sbomState.textContent;
  const s6ReportsVisible = [sbomRow, isoRow].every((row) => !row.classList.contains("is-hidden"));
  finishInitialStatus(response({
    can_start_scan: false,
    service: { installed: true },
    worker: { worker_running: true },
    organizer: { status: "WAITING_FOR_SCAN", binder_deliverables: [] },
  }));
  await new Promise(setImmediate);
  const keptScanResult = !openBinderS6.disabled && scanStatus.textContent === s6ScanStatus &&
    compTxt.textContent === s6Companion;
  await click(primBtn); // Open CompliAhead -> #view-organizer
  const openedOrg = !vOrg.classList.contains("is-hidden") && vOnb.classList.contains("is-hidden");
  const firstPosted = posted;

  await click(jumpScope);
  await click(chipSrc);
  await click(chipGov);
  const emptyScopeLabel = scopeLbl.textContent;
  await click(primBtn);
  await click(oaiBtn);
  await click(primBtn);
  await click(secBtn);
  await click(primBtn);
  const emptyScopeStatus = scanStatus.textContent;
  const emptyScopeReportsHidden = openBinderS6.disabled &&
    [sbomRow, isoRow].every((row) => row.classList.contains("is-hidden"));

  console.log(JSON.stringify({
    s2Label, folder3Text, folder2Text, s3Sec, s4Sec, s5Label, defaultCloud, selectedCloud, defaultAlwaysOn,
    s6PreviewVisible, s6Companion, s6BinderUnlocked, s6ScanStatus, s6ReportState, s6ReportsVisible,
    firstPosted, keptScanResult, openedOrg, emptyScopeLabel, emptyScopeStatus, emptyScopeReportsHidden,
    emptyPosted: posted,
  }));
})();
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            res = subprocess.run(
                [str(node_bin), "-e", harness, str(js_path)],
                cwd=tmpdir,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=10,
                check=True,
            )
        out = json.loads(res.stdout.strip())
        self.assertEqual(out["s2Label"], "Customize setup")
        self.assertEqual(out["folder3Text"], "3 folders selected")
        self.assertEqual(out["folder2Text"], "2 folders selected")
        self.assertEqual(out["s3Sec"], "Skip optional")
        self.assertEqual(out["s4Sec"], "Set up later")
        self.assertEqual(out["s5Label"], "Start first scan")
        self.assertEqual(out["defaultCloud"], [None, None])
        self.assertIsNone(out["selectedCloud"])
        self.assertEqual(out["defaultAlwaysOn"], "false")
        self.assertTrue(out["s6PreviewVisible"])
        self.assertEqual(out["s6Companion"], "Background worker idle")
        self.assertTrue(out["s6BinderUnlocked"])
        self.assertEqual(out["s6ScanStatus"], "Partial evidence · Selected project folders")
        self.assertEqual(out["s6ReportState"], "Partial")
        self.assertTrue(out["s6ReportsVisible"])
        self.assertFalse(out["firstPosted"]["always_on"])
        self.assertEqual(out["firstPosted"]["watch_scope"], "workspace_only")
        self.assertEqual(out["firstPosted"]["selected_folders"], ["src/", "governance/"])
        self.assertEqual(out["firstPosted"]["cloud_scopes"], [])
        self.assertTrue(out["keptScanResult"])
        self.assertTrue(out["openedOrg"])
        self.assertEqual(out["emptyScopeLabel"], "No project files selected")
        self.assertEqual(out["emptyScopeStatus"], "No project files selected")
        self.assertTrue(out["emptyScopeReportsHidden"])
        self.assertEqual(out["emptyPosted"]["watch_scope"], "workspace_only")
        self.assertEqual(out["emptyPosted"]["selected_folders"], [])
        self.assertEqual(out["emptyPosted"]["cloud_scopes"], [])


if __name__ == "__main__":
    unittest.main()
