"""
Phase 18: end-to-end surface wiring.

HTTP tests talk to a real loopback server. DOM tests parse the real `index.html`, run the real scripts in a Node VM,
and bridge `fetch` to that same server, so no response is stubbed.
"""

from __future__ import annotations

import ast
import base64
import contextlib
import hashlib
import html.parser
import io
import json
import os
import shutil
import random
import re
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(ROOT / "tests"))

from guardian_enrollment_support import enroll_with_tty_approval  # noqa: E402
from test_phase5_multimodal_verification import _build_signed_webauthn_assertion, _generate_p256_keypair_openssl  # noqa: E402

from apps.autopilot.binder_verifier import _read_zip_entries  # noqa: E402
from apps.autopilot.os_service import cli_run_autopilot  # noqa: E402
from apps.command_center.http_transport import STATIC_ROUTES, create_command_center_http_server  # noqa: E402
from apps.command_center.shield_lab import exported_shield_callables, list_shields, run_shield  # noqa: E402
from apps.desktop_shell.deep_link_router import parse_and_validate_deep_link, studio_navigation_path  # noqa: E402
from apps.verification.biometric_quorum_engine import generate_multimodal_challenge  # noqa: E402
from apps.verification.cameraless_quorum import verify_orb_trace, verify_rms_energy  # noqa: E402
from apps.verification.companion_receipt_verifier import canonical_companion_transcript  # noqa: E402
from apps.verification.guardian_enrollment_gate import (  # noqa: E402
    ENROLLMENT_TICKET_WINDOW_NS,
    _approve_python_executable,
    approve_command,
    guardian_key_sha256,
    require_enrollment_approval,
)
from apps.verification.portal_server import create_portal_http_server  # noqa: E402
from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402

STATIC = ROOT / "apps/command_center/static"
PWA = ROOT / "apps/verification/mobile_pwa"
VOID_TAGS = {"meta", "link", "img", "input", "br", "hr", "source"}


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _TreeBuilder(html.parser.HTMLParser):
    """Turns a real page into the JSON tree the Node harness rebuilds as a DOM."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root: dict = {"tag": "body", "attrs": {}, "children": [], "text": ""}
        self.stack = [self.root]

    def handle_starttag(self, tag: str, attrs: list) -> None:
        if tag in ("html", "head", "body"):
            return
        node = {"tag": tag, "attrs": {k: (v or "") for k, v in attrs}, "children": [], "text": ""}
        self.stack[-1]["children"].append(node)
        if tag not in VOID_TAGS:
            self.stack.append(node)

    def handle_endtag(self, tag: str) -> None:
        if tag not in ("html", "head", "body") and tag not in VOID_TAGS and len(self.stack) > 1:
            self.stack.pop()

    def handle_data(self, data: str) -> None:
        if data.strip():
            self.stack[-1]["text"] += data.strip()


def _page_tree(path: Path) -> dict:
    builder = _TreeBuilder()
    builder.feed(path.read_text(encoding="utf-8"))
    return builder.root


NODE_HARNESS = r"""
const fs = require("fs");
const vm = require("vm");
const spec = JSON.parse(fs.readFileSync(0, "utf8"));
const report = { errors: [] };
process.on("unhandledRejection", (e) => report.errors.push(String(e)));

function parseSimple(sel) {
  const out = { tag: null, id: null, classes: [], attrs: [] };
  const re = /([a-zA-Z][a-zA-Z0-9-]*)|#([\w-]+)|\.([\w-]+)|\[([\w-]+)(?:=["']?([^"'\]]*)["']?)?\]/g;
  let m;
  while ((m = re.exec(sel))) {
    if (m[1]) out.tag = m[1].toLowerCase();
    else if (m[2]) out.id = m[2];
    else if (m[3]) out.classes.push(m[3]);
    else out.attrs.push([m[4], m[5]]);
  }
  return out;
}
function matchesSimple(n, s) {
  if (s.tag && n.tag !== s.tag) return false;
  if (s.id && n.id !== s.id) return false;
  if (!s.classes.every((c) => n.classList.contains(c))) return false;
  return s.attrs.every(([k, v]) => n.getAttribute(k) !== null && (v === undefined || n.getAttribute(k) === v));
}
function matchesSelector(n, sel) {
  return sel.split(",").some((part) => {
    const chain = part.trim().split(/\s+/).map(parseSimple);
    if (!matchesSimple(n, chain[chain.length - 1])) return false;
    let cur = n.parentElement;
    for (let i = chain.length - 2; i >= 0; i--) {
      while (cur && !matchesSimple(cur, chain[i])) cur = cur.parentElement;
      if (!cur) return false;
      cur = cur.parentElement;
    }
    return true;
  });
}
class El {
  constructor(tag, attrs, doc) {
    this.nodeType = 1;
    this.tag = tag;
    this.tagName = tag.toUpperCase();
    this.attrs = Object.assign({}, attrs || {});
    this.children = [];
    this.parentElement = null;
    this.listeners = {};
    this.ownText = "";
    this.value = this.attrs.value || "";
    this.disabled = false;
    this.href = this.attrs.href || "";
    this.width = 400;
    this.height = 180;
    this.contentWindow = tag === "iframe" ? { postMessage(m, o) { report.frameMessages = (report.frameMessages || []).concat([m]); } } : undefined;
    const set = new Set(String(this.attrs.class || "").split(/\s+/).filter(Boolean));
    this.classList = {
      add: (...c) => c.forEach((x) => set.add(x)),
      remove: (...c) => c.forEach((x) => set.delete(x)),
      contains: (x) => set.has(x),
      toggle: (x, f) => { const on = f !== undefined ? Boolean(f) : !set.has(x); if (on) set.add(x); else set.delete(x); return on; },
    };
    Object.defineProperty(this, "className", { get: () => Array.from(set).join(" "), set: (v) => { set.clear(); String(v).split(/\s+/).filter(Boolean).forEach((x) => set.add(x)); } });
  }
  get id() { return this.attrs.id || ""; }
  set id(v) { this.attrs.id = String(v); }
  get firstChild() { return this.children[0] || null; }
  get textContent() { return this.ownText + this.children.map((c) => c.textContent).join(""); }
  set textContent(v) { this.children = []; this.ownText = String(v); }
  appendChild(c) { c.parentElement = this; this.children.push(c); return c; }
  removeChild(c) { this.children = this.children.filter((x) => x !== c); return c; }
  getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? String(this.attrs[k]) : null; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  removeAttribute(k) { delete this.attrs[k]; }
  matches(sel) { return matchesSelector(this, sel); }
  closest(sel) { let c = this; while (c) { if (c.matches(sel)) return c; c = c.parentElement; } return null; }
  querySelectorAll(sel) { const out = []; const walk = (n) => n.children.forEach((c) => { if (c.matches(sel)) out.push(c); walk(c); }); walk(this); return out; }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); }
  removeEventListener(t, f) { this.listeners[t] = (this.listeners[t] || []).filter((x) => x !== f); }
  focus() {}
  scrollIntoView() {}
  click() { dispatch(this, "click"); }
  getContext() { return new Proxy({}, { get: () => () => {}, set: () => true }); }
  getBoundingClientRect() { return { left: 0, top: 0, width: 400, height: 180 }; }
}
const documentListeners = {};
const windowListeners = {};
function dispatch(target, type) {
  const ev = { type, target, preventDefault() {}, stopPropagation() {} };
  let cur = target;
  while (cur) { (cur.listeners[type] || []).slice().forEach((f) => f(ev)); cur = cur.parentElement; }
  (documentListeners[type] || []).slice().forEach((f) => f(ev));
}
function build(n, doc) {
  const el = new El(n.tag, n.attrs, doc);
  el.ownText = n.text || "";
  n.children.forEach((c) => el.appendChild(build(c, doc)));
  return el;
}
const root = build(spec.tree);
const document = {
  readyState: "complete",
  body: root,
  documentElement: root,
  getElementById: (id) => root.querySelector("#" + id),
  querySelector: (s) => root.querySelector(s),
  querySelectorAll: (s) => root.querySelectorAll(s),
  createElement: (t) => new El(t.toLowerCase(), {}),
  addEventListener: (t, f) => { (documentListeners[t] = documentListeners[t] || []).push(f); },
  removeEventListener: () => {},
};
const pageUrl = new URL(spec.path, spec.base);
const windowObj = {
  location: pageUrl,
  addEventListener: (t, f) => { (windowListeners[t] = windowListeners[t] || []).push(f); },
  removeEventListener: () => {},
  parent: null,
  btoa: (s) => Buffer.from(s, "binary").toString("base64"),
  atob: (s) => Buffer.from(s, "base64").toString("binary"),
  history: { replaceState() {}, pushState() {} },
};
windowObj.parent = windowObj;
const ctx = {
  window: windowObj, document, console, URL, URLSearchParams, setTimeout, clearTimeout, setInterval, clearInterval,
  performance, TextEncoder, TextDecoder, Uint8Array, ArrayBuffer, JSON, Math, Promise, Date,
  location: pageUrl,
  navigator: { userAgent: "phase18", mediaDevices: undefined, credentials: undefined, serviceWorker: undefined, clipboard: undefined },
  fetch: (u, o) => fetch(new URL(String(u), spec.base), o),
  btoa: windowObj.btoa, atob: windowObj.atob,
};
windowObj.document = document;
windowObj.navigator = ctx.navigator;
windowObj.fetch = ctx.fetch;
vm.createContext(ctx);
for (const file of spec.scripts) {
  vm.runInContext(fs.readFileSync(file, "utf8"), ctx, { filename: file });
}
const $ = (id) => document.getElementById(id);
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(check, label) {
  for (let i = 0; i < 300; i++) {
    if (check()) return true;
    await wait(20);
  }
  report.errors.push("TIMEOUT:" + label);
  return false;
}
const scenarios = {
  async organizer() {
    report.organizerVisible = !$("view-organizer").classList.contains("is-hidden");
    await until(() => document.querySelector("[data-deliverable-id]"), "binder row");
    report.teamPill = $("org-pill-team").textContent;
    report.marketsPill = $("org-pill-markets").textContent;
    report.advSummary = $("adv-onboarding-summary").textContent;
    report.tierSelect = $("select-compliance-tier").value;
    document.querySelector("[data-deliverable-id]").click();
    await until(() => $("org-detail-body").textContent.length > 0, "deliverable text");
    report.detailMeta = $("org-detail-meta").textContent;
    report.detailBodyLength = $("org-detail-body").textContent.length;
    document.querySelector("[data-fix-id]").click();
    await until(() => $("org-detail-meta").textContent.includes("Staged SHA-256"), "fix preview");
    report.diff = $("org-detail-body").textContent;
    report.applyHidden = $("btn-org-apply-fix").classList.contains("is-hidden");
    $("btn-org-apply-fix").click();
    await until(() => $("org-detail-meta").textContent.startsWith("Applied to"), "apply");
    report.applied = $("org-detail-meta").textContent;
    document.querySelector('[data-org-cpu-mode="balanced"]').click();
    await until(() => $("org-cpu-status").textContent.includes("balanced"), "cpu mode");
    report.cpuStatus = $("org-cpu-status").textContent;
    const scan = $("btn-organizer-scan-now");
    await until(() => !document.querySelector('[data-org-cpu-mode="balanced"]').disabled, "CPU refresh");
    scan.click();
    report.rescanStarted = scan.textContent === "Scanning...";
    await until(() => scan.textContent !== "Scanning...", "rescan");
  },
  async shields() {
    await until(() => $("tab-shields").classList.contains("active"), "tab routing");
    await until(() => !$("view-advanced-studio").classList.contains("is-hidden"), "completed setup routing");
    report.shieldsTabActive = $("tab-shields").classList.contains("active");
    report.advancedVisible = !$("view-advanced-studio").classList.contains("is-hidden");
    await until(() => document.querySelector("[data-shield-run]"), "shield rows");
    report.shieldRows = document.querySelectorAll("[data-shield-row]").length;
    report.runButtons = document.querySelectorAll("[data-shield-run]").length;
    document.querySelector("[data-shield-run]").click();
    await until(() => $("shield-lab-output").textContent.includes('"shield"'), "shield output");
    report.shieldOutput = JSON.parse($("shield-lab-output").textContent);
    report.notMeasured = $("shield-lab-scope").textContent;
  },
  async quorumTab() {
    await until(() => $("tab-quorum").classList.contains("active"), "tab routing");
    report.quorumTabActive = $("tab-quorum").classList.contains("active");
    const button = $("btn-verify-full-quorum") || $("btn-verify-quorum");
    if (button) button.click();
    await until(() => $("quorum-verdict-log").textContent.includes("Still needed"), "refusal text");
    report.verdictLog = $("quorum-verdict-log").textContent;
    await until(() => $("quorum-handoff-status").textContent.includes("waiting"), "handoff polling");
    report.handoff = $("quorum-handoff-status").textContent;
  },
  async mcp() {
    const frame = $("mcp-widget-embed");
    const ev = { source: frame.contentWindow, origin: pageUrl.origin, data: { jsonrpc: "2.0", id: 7, method: "tools/list", params: {} } };
    (windowListeners.message || []).forEach((f) => f(ev));
    await until(() => report.frameMessages && report.frameMessages.length > 0, "rpc reply");
    report.rpcReply = report.frameMessages[0];
    const before = report.frameMessages.length;
    const forged = { source: { postMessage() {} }, origin: pageUrl.origin, data: { jsonrpc: "2.0", id: 8, method: "tools/list" } };
    (windowListeners.message || []).forEach((f) => f(forged));
    const crossOrigin = { source: frame.contentWindow, origin: "http://other.example", data: { jsonrpc: "2.0", id: 9, method: "tools/list" } };
    (windowListeners.message || []).forEach((f) => f(crossOrigin));
    await wait(150);
    report.repliesAfterForged = report.frameMessages.length - before;
  },
  async pwa() {
    $("btn-load").click();
    await until(() => /challenge_b64url|Error|refus|unknown|used/i.test($("status-log").textContent), "challenge join");
    report.statusLog = $("status-log").textContent;
    report.summary = $("challenge-summary") ? $("challenge-summary").textContent : "";
  },
  async osLayer() {
    report.hostMode = document.body.getAttribute("data-host");
    await until(() => $("live-telemetry-badge").getAttribute("data-live") === "true", "os-layer live bootstrap");
    report.liveBadge = $("live-telemetry-badge").textContent;
    document.querySelector('[data-evidence="ropa"]').click();
    await until(() => $("document-merkle").textContent.includes("proof_verifies=true"), "deliverable merkle");
    report.merkle = $("document-merkle").textContent;
    report.docExcerptLen = $("document-text-well").textContent.length;
    $("close-inspector").click();
    $("inspect-diff").click();
    await until(() => $("inspector-diff-sha").textContent.includes("Staged SHA-256:"), "staged fix preview");
    report.diffSha = $("inspector-diff-sha").textContent;
    $("close-inspector").click();
    $("eco-toggle").click();
    await until(() => $("guardian-meta").textContent.includes("Eco (balanced)"), "eco cpu toggle");
    report.guardianMeta = $("guardian-meta").textContent;
    $("authorize-release").click();
    await until(() => /^Confirm code:\s*\d+/.test($("confirmation-label").textContent), "live challenge mint");
    $("simulate-passkey").click();
    const codeMatch = $("confirmation-label").textContent.match(/Confirm code:\s*(\d+)/);
    const rightCode = codeMatch ? codeMatch[1] : "42";
    const wrongBtn = document.querySelectorAll("#watch-card [data-number]").find((b) => b.getAttribute("data-number") !== rightCode);
    wrongBtn.click();
    report.mismatchMsg = $("ceremony-message").textContent;
    report.mismatchPill = $("island-gate-pill").textContent;
    $("close-ceremony").click();
    document.querySelector('[data-adversary="reset"]').click();
    await until(() => $("island-gate-pill").textContent === "ready_for_review", "reset after mismatch");
    $("authorize-release").click();
    await until(() => /^Confirm code:\s*\d+/.test($("confirmation-label").textContent), "second challenge mint");
    $("mutate-during-ceremony").click();
    report.mutateMsg = $("ceremony-message").textContent;
    $("close-ceremony").click();
    document.querySelector('[data-adversary="reset"]').click();
    await until(() => $("island-gate-pill").textContent === "ready_for_review", "reset after mutate");
    $("authorize-release").click();
    await until(() => /^Confirm code:\s*\d+/.test($("confirmation-label").textContent), "third challenge mint");
    const m3 = $("confirmation-label").textContent.match(/Confirm code:\s*(\d+)/);
    const code3 = m3 ? m3[1] : "42";
    $("simulate-passkey").click();
    const rightBtn = document.querySelectorAll("#watch-card [data-number]").find((b) => b.getAttribute("data-number") === code3);
    rightBtn.click();
    await until(() => $("receipt-view").getAttribute("hidden") === null, "receipt issued");
    report.receiptJson = $("receipt-json").textContent;
    $("close-ceremony").click();
    $("expand-islands").click();
    document.querySelector('[data-studio-tab="auditor"]').click();
    await until(() => $("auditor-table-body").children.length > 0, "auditor verify");
    report.sectionRows = Array.from($("auditor-table-body").children, row => row.children.map(cell => cell.textContent));
    report.auditorSummary = $("auditor-summary-copy").textContent;
    document.querySelector('[data-studio-tab="brand"]').click();
    $("brand-check").click();
    await until(() => $("brand-ipa").textContent.includes("Soundex"), "brand check");
    report.brandIpa = $("brand-ipa").textContent;
  },
};
scenarios[spec.scenario]()
  .catch((e) => report.errors.push(String(e && e.stack || e)))
  .finally(() => { process.stdout.write(JSON.stringify(report)); process.exit(0); });
"""


class _LiveStudio:
    """A real Command Center on a free loopback port with a temporary workspace."""

    def __init__(self, workspace: Path) -> None:
        self.port = _free_port()
        self.base = f"http://localhost:{self.port}"
        self.server, self.studio = create_command_center_http_server(port=self.port, workspace_root=workspace)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.csrf = self.get("/api/bootstrap-meta")[1]["csrf_token"]

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def raw(self, method: str, path: str, data: bytes | None = None, headers: dict | None = None) -> tuple[int, dict, bytes]:
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=60) as res:
                return res.status, dict(res.headers.items()), res.read()
        except urllib.error.HTTPError as err:
            return err.code, dict(err.headers.items()), err.read()

    def get(self, path: str) -> tuple[int, dict]:
        code, _, body = self.raw("GET", path)
        return code, json.loads(body)

    def post(self, path: str, payload: dict, csrf: bool = True) -> tuple[int, dict]:
        hdrs = {"Content-Type": "application/json", **({"X-CompliAhead-CSRF": self.csrf, "X-Nomos-CSRF": self.csrf} if csrf else {})}
        code, _, body = self.raw("POST", path, json.dumps(payload).encode("utf-8"), hdrs)
        return code, json.loads(body)


class _StudioCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.ws = Path(cls._tmp.name)
        cls.live = _LiveStudio(cls.ws)
        code, _ = cls.live.post("/api/autopilot/scan-now", {})
        if code != 200:
            raise AssertionError(f"binder build failed: {code}")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.live.close()
        cls._tmp.cleanup()

    def _first_deliverable(self) -> str:
        return self.live.get("/api/autopilot/status")[1]["organizer"]["binder_deliverables"][0]["filename"]


class TestAutopilotHttp(_StudioCase):
    def test_deliverable_inspection_recomputes_digest_and_merkle_proof(self) -> None:
        code, doc = self.live.get("/api/autopilot/deliverable?id=" + self._first_deliverable())
        self.assertEqual(code, 200)
        self.assertEqual(doc["sha256_computed"], hashlib.sha256(doc["text"].encode("utf-8")).hexdigest())
        self.assertTrue(doc["digest_matches_manifest"])
        self.assertTrue(doc["merkle"]["proof_verifies"])
        self.assertEqual(self.live.get("/api/autopilot/deliverable?id=../../etc/passwd")[0], 404)

    def test_tampered_deliverable_is_reported_as_a_digest_mismatch(self) -> None:
        name = self._first_deliverable()
        path = next(self.ws.rglob(name))
        original = path.read_bytes()
        path.write_bytes(original + b" ")
        try:
            code, doc = self.live.get("/api/autopilot/deliverable?id=" + name)
            self.assertEqual((code, doc["error"]), (409, "BINDER_CHANGED"))
            self.assertFalse(doc["digest_matches_manifest"])
            self.assertNotIn("text", doc)
            other = self.live.get("/api/autopilot/deliverable?id=other.json")
            self.assertEqual(other[0], 409)
            self.assertNotIn("digest_matches_manifest", other[1])
        finally:
            path.write_bytes(original)

    def test_preview_and_copy_require_the_staged_revision_from_the_scan(self) -> None:
        fixes = self.live.get("/api/autopilot/status")[1]["organizer"]["staged_fixes"]
        fix = next(row for row in fixes if not row["applied"])
        target = next(p for p in self.ws.rglob(fix["filename"]) if p.parent.name == "staged_fixes")
        before = target.read_bytes()
        changed = before + b"other revision"
        try:
            target.write_bytes(changed)
            get = self.live.get("/api/autopilot/fix-preview?id=" + fix["fix_id"])
            post = self.live.post("/api/autopilot/apply-fix", {
                "id": fix["fix_id"], "expected_sha256": hashlib.sha256(changed).hexdigest()})
            for code, data in (get, post):
                self.assertEqual((code, data.get("error")), (409, "STAGED_FIX_CHANGED_SINCE_SCAN"))
                self.assertNotIn("unified_diff", data)
            self.assertFalse((target.parent.parent / "applied_fixes" / target.name).exists())
        finally:
            target.write_bytes(before)

    def test_single_fix_preview_compare_and_swap_then_apply(self) -> None:
        fixes = self.live.get("/api/autopilot/status")[1]["organizer"]["staged_fixes"]
        fix_id = next(f["fix_id"] for f in fixes if not f["applied"])
        code, preview = self.live.get("/api/autopilot/fix-preview?id=" + fix_id)
        self.assertEqual(code, 200)
        self.assertFalse(preview["modifies_project_source"])
        self.assertIn("+", preview["unified_diff"])
        stale = self.live.post("/api/autopilot/apply-fix", {"id": fix_id, "expected_sha256": "0" * 64})
        self.assertEqual(stale[0], 409)
        self.assertEqual(self.live.post("/api/autopilot/apply-fix", {"id": fix_id, "expected_sha256": preview["staged_sha256"]}, csrf=False)[0], 403)
        applied = self.live.post("/api/autopilot/apply-fix", {"id": fix_id, "expected_sha256": preview["staged_sha256"]})
        self.assertEqual(applied[0], 200)
        fixes_after = {f["fix_id"]: f for f in self.live.get("/api/autopilot/status")[1]["organizer"]["staged_fixes"]}
        self.assertTrue(fixes_after[fix_id]["applied"])
        self.assertEqual(sum(1 for f in fixes_after.values() if f["applied"]), sum(1 for f in fixes if f["applied"]) + 1)

    def test_cpu_mode_toggle_and_onboarding_state_round_trip(self) -> None:
        self.assertEqual(self.live.post("/api/autopilot/cpu-mode", {"cpu_mode": "balanced"})[0], 200)
        self.assertEqual(self.live.post("/api/autopilot/cpu-mode", {"cpu_mode": "unbounded"})[0], 400)
        self.assertEqual(self.live.post("/api/autopilot/toggle-service", {"enable": False, "dry_os_register": True})[0], 200)
        state = {"scale": "enterprise", "surface": "media_voice", "regions": ["eu"], "slide": 3}
        self.assertEqual(self.live.post("/api/autopilot/onboarding-state", {"state": state})[0], 200)
        loaded = self.live.get("/api/autopilot/status")[1]["onboarding_state"]
        self.assertEqual((loaded["scale"], loaded["surface"], loaded["regions"], loaded["slide"]), ("enterprise", "media_voice", ["eu"], 3))
        self.assertEqual(self.live.post("/api/autopilot/onboarding-state", {"state": {"unknown_key": 1}})[0], 200)
        self.assertNotIn("unknown_key", self.live.get("/api/autopilot/onboarding-state")[1]["onboarding_state"])
        self.assertEqual(self.live.post("/api/autopilot/onboarding-state", {"state": {"scale": "galaxy"}})[0], 400)
        self.assertEqual(self.live.post("/api/autopilot/onboarding-state", {"state": {"slide": 99}})[0], 400)

    def test_cli_binder_preview_and_apply_match_http(self) -> None:
        def run(*args: str) -> tuple[int, dict]:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_run_autopilot([args[0], "--workspace", str(self.ws), *args[1:]])
            return rc, json.loads(buf.getvalue())

        rc, summary = run("binder")
        self.assertEqual(rc, 0)
        self.assertTrue(summary["binder_deliverables"])
        self.assertEqual(run("binder", "--id", "missing.json")[0], 1)
        rc_doc, doc = run("binder", "--id", self._first_deliverable())
        self.assertEqual(rc_doc, 0)
        self.assertTrue(doc["merkle"]["proof_verifies"])
        fix_id = summary["staged_fixes"][0]["fix_id"]
        rc_prev, preview = run("fix-preview", "--id", fix_id)
        self.assertEqual(rc_prev, 0)
        self.assertEqual(run("apply-fix", "--id", fix_id, "--sha", "0" * 64)[0], 1)
        self.assertEqual(run("apply-fix", "--id", fix_id, "--sha", preview["staged_sha256"])[0], 0)


class TestStudioQuorumRoutes(_StudioCase):
    def test_studio_tab4_routes_reach_the_portal_with_the_studio_csrf_token(self) -> None:
        minted = self.live.get("/api/quorum-challenge?semantic_target=PUBLISH_RELEASE")[1]["challenge"]
        cid = minted["challenge_b64url"]
        self.assertEqual(self.live.get("/api/challenge-status?challenge_id=" + cid)[1]["status"], "PENDING")
        code, verdict = self.live.post("/api/quorum-verify", {"challenge_b64url": cid, "liveness_path": "CAMERALESS"})
        self.assertEqual(code, 403)
        self.assertEqual(verdict["liveness_tier"], "CAMERALESS")
        self.assertFalse(verdict["quorum_verified"])
        self.assertEqual(self.live.get("/api/challenge-status?challenge_id=" + cid)[1]["status"], "REFUSED")
        self.assertEqual(self.live.post("/api/quorum-verify", {"challenge_b64url": cid, "liveness_path": "CAMERALESS"})[0], 400)

    def test_studio_wallet_pass_download_link_serves_bytes(self) -> None:
        code, data = self.live.post("/api/wallet-pass", {})
        self.assertEqual(code, 200, data)
        dl_code, hdrs, body = self.live.raw("GET", data["pkpass_download_url"])
        self.assertEqual(dl_code, 200)
        self.assertEqual(hashlib.sha256(body).hexdigest(), data["pkpass_sha256"])


class TestAuditorAndSurfaces(_StudioCase):
    def _zip(self) -> bytes:
        return self.live.raw("GET", "/api/autopilot/binder.zip")[2]

    def _verify(self, data: bytes) -> tuple[int, dict]:
        return self.live.post("/api/auditor/verify-binder", {"binder_zip_b64": base64.b64encode(data).decode("ascii")})

    def test_untouched_binder_passes_and_never_claims_conformity(self) -> None:
        code, out = self._verify(self._zip())
        self.assertEqual(code, 200)
        self.assertTrue(out["digests_ok"], out)
        self.assertFalse(out["manifest_authenticated"])
        self.assertFalse(out["conformity_claimed"])
        self.assertIn("NOT CLAIMED", out["conformity"])
        self.assertTrue(out["clauses"])

    def test_tampered_file_fails_the_digest_check(self) -> None:
        out_buf = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(self._zip())) as src, zipfile.ZipFile(out_buf, "w") as dst:
            target = next(n for n in src.namelist() if n.startswith("audit_binder/"))
            for name in src.namelist():
                dst.writestr(name, src.read(name) + (b" " if name == target else b""))
        _, out = self._verify(out_buf.getvalue())
        self.assertFalse(out["digests_ok"])
        self.assertFalse(out["integrity_ok"])

    def test_traversal_entry_and_non_zip_are_refused(self) -> None:
        out_buf = io.BytesIO()
        with zipfile.ZipFile(out_buf, "w") as dst:
            dst.writestr("../evil.json", b"{}")
        for data in (out_buf.getvalue(), b"not a zip"):
            _, out = self._verify(data)
            self.assertFalse(out["integrity_ok"])
            self.assertTrue(out["error"])
            self.assertFalse(out["conformity_claimed"])

    def test_corrupt_deflate_member_gets_a_reply_not_a_dropped_connection(self) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as dst:
            dst.writestr("manifest.json", b'{"a":1}' * 200)
        raw = bytearray(buf.getvalue())
        start = 30 + len("manifest.json")
        raw[start:start + 12] = bytes(b ^ 0xFF for b in raw[start:start + 12])
        _, out = self._verify(bytes(raw))
        self.assertTrue(out["error"].startswith("ZIP_UNREADABLE"), out)
        self.assertFalse(out["integrity_ok"])
        self.assertFalse(out["conformity_claimed"])

    def test_binders_with_mutated_compressed_bytes_never_raise(self) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(self._zip())) as src, zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as dst:
            for name in src.namelist():
                dst.writestr(name, src.read(name))
        good = buf.getvalue()
        with zipfile.ZipFile(io.BytesIO(good)) as zf:
            info = next(i for i in zf.infolist() if i.compress_type == zipfile.ZIP_DEFLATED and i.compress_size > 64)
        name_len, extra_len = struct.unpack("<HH", good[info.header_offset + 26:info.header_offset + 30])
        start, rng = info.header_offset + 30 + name_len + extra_len, random.Random(42)
        for _ in range(400):
            data = bytearray(good)
            for _ in range(rng.randint(1, 4)):
                data[start + rng.randrange(info.compress_size)] = rng.randrange(256)
            entries, reason = _read_zip_entries(bytes(data))
            self.assertTrue(entries is not None or reason)

    def test_local_binder_csrf_and_cross_site_guards(self) -> None:
        self.assertEqual(self.live.post("/api/auditor/verify-binder", {"use_local_binder": True})[0], 200)
        self.assertEqual(self.live.post("/api/auditor/verify-binder", {"use_local_binder": True}, csrf=False)[0], 403)
        code, _, _ = self.live.raw("GET", "/api/autopilot/status", headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(code, 403)

    def test_every_static_route_serves_and_new_pages_have_csp(self) -> None:
        for route in STATIC_ROUTES:
            with self.subTest(route=route):
                code, hdrs, body = self.live.raw("GET", route)
                self.assertEqual(code, 200)
                self.assertTrue(body)
                self.assertNotIn("unsafe-inline", hdrs.get("Content-Security-Policy", ""))

    def test_surfaces_report_observed_status_codes(self) -> None:
        code, report = self.live.get("/api/surfaces")
        self.assertEqual(code, 200)
        self.assertTrue(all(s["status_code"] == 200 for s in report["http_surfaces"]), report["http_surfaces"])
        self.assertTrue(all("file_present" in s for s in report["file_surfaces"]))

    def test_c2pa_sandbox_reports_markers_without_validating_signatures(self) -> None:
        payload = {"filename": "a.bin", "media_b64": base64.b64encode(b"plain bytes").decode("ascii")}
        code, out = self.live.post("/api/sandbox/c2pa-media", payload)
        self.assertEqual(code, 200)
        self.assertEqual(out["sha256"], hashlib.sha256(b"plain bytes").hexdigest())
        self.assertFalse(out["signature_validated"])

    def test_mcp_router_answers_with_no_granted_scopes(self) -> None:
        code, out = self.live.post("/api/mcp-jsonrpc", {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        self.assertEqual(code, 200)
        self.assertEqual(out["id"], 1)
        self.assertTrue(out["result"]["tools"])


class TestShieldLab(unittest.TestCase):
    def test_registry_equals_exported_callables_with_nothing_padded(self) -> None:
        data = list_shields()
        self.assertEqual(sorted(s["name"] for s in data["shields"]), sorted(exported_shield_callables()))
        self.assertEqual(data["count"], len(exported_shield_callables()))

    def test_every_runnable_shield_executes_its_sample(self) -> None:
        for item in list_shields()["shields"]:
            with self.subTest(shield=item["name"]):
                code, out = run_shield(item["name"])
                if item["runnable"]:
                    self.assertEqual(code, 200, out)
                    self.assertTrue(out["ok"], out)
                else:
                    self.assertNotEqual(code, 200)
                    self.assertTrue(item["not_runnable_reason"])

    def test_unknown_shield_and_foreign_argument_keys_are_refused(self) -> None:
        self.assertEqual(run_shield("os.system")[0], 404)
        editable = next(s for s in list_shields()["shields"] if s["runnable"] and s["editable"])
        self.assertEqual(run_shield(editable["name"], {"not_a_sample_key": 1})[0], 400)


class TestUmaskIsAppliedByEntryPoints(unittest.TestCase):
    def _umask_after(self, statement: str) -> str:
        code = f"import os, sys; os.umask(0o022); sys.path.insert(0, sys.argv[1]); {statement}; print(oct(os.umask(0o022)))"
        proc = subprocess.run([sys.executable, "-I", "-c", code, str(ROOT)], capture_output=True, text=True, timeout=60, check=False, cwd=str(ROOT))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout.strip().splitlines()[-1]

    def test_engine_import_leaves_umask_unchanged(self) -> None:
        self.assertEqual(self._umask_after("import engine"), "0o0" if sys.platform == "win32" else "0o22")

    def test_shadow_daemon_main_applies_umask(self) -> None:
        self.assertEqual(self._umask_after("import shields.shadow_daemon"), "0o0" if sys.platform == "win32" else "0o22")
        with tempfile.TemporaryDirectory() as tmp:
            stmt = f"import shields.shadow_daemon as d; d.scan_once = lambda dirs: None; d._cli_main(['shadow', {tmp!r}])"
            self.assertEqual(self._umask_after(stmt), "0o0" if sys.platform == "win32" else "0o77")

    def test_every_entry_point_sets_its_own_umask(self) -> None:
        entry = [p for p in _live_python_sources() if any(_is_main_guard(n) for n in ast.parse(p.read_text(encoding="utf-8")).body)]
        self.assertGreater(len(entry), 20)
        missing = [str(p.relative_to(ROOT)) for p in entry if not entry_point_sets_umask(p.read_text(encoding="utf-8"), _read_module)]
        self.assertEqual(missing, [])

    def test_umask_checker_refuses_entry_points_that_do_not_set_it(self) -> None:
        guard = "\n\nif __name__ == '__main__':\n    main()\n"
        self.assertFalse(entry_point_sets_umask("def main():\n    return 0" + guard, lambda _m: None))
        self.assertFalse(entry_point_sets_umask("import os\n\ndef other():\n    os.umask(0o077)\n\ndef main():\n    return 0" + guard, lambda _m: None))
        self.assertTrue(entry_point_sets_umask("import os\n\ndef main():\n    os.umask(0o077)" + guard, lambda _m: None))

    def test_ledger_files_stay_private_at_rest_under_a_permissive_umask(self) -> None:
        code = (
            "import os, stat, sys, tempfile, pathlib\nsys.path.insert(0, sys.argv[1])\nos.umask(0o022)\n"
            "from engine.integrity_ledger import PersistentWormLedgerFIM as L\n"
            "with tempfile.TemporaryDirectory() as t:\n"
            "    ws = pathlib.Path(t); (ws / 'a.txt').write_text('x'); led = L(ws)\n"
            "    led.create_checkpoint(event_type='PROBE'); led.append_audit_event('PROBE', 'PROBE_EVENT', {})\n"
            "    led.set_scoped_write_lease(['tests/**'], label='PROBE', ttl_seconds=60)\n"
            "    data = ws / '.nomos42_data'\n"
            "    for p in [data, *sorted(data.rglob('*'))]:\n"
            "        print(oct(stat.S_IMODE(os.lstat(p).st_mode)), 'd' if p.is_dir() else 'f', p.relative_to(ws).as_posix())\n"
        )
        proc = subprocess.run([sys.executable, "-I", "-c", code, str(ROOT)], capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rows = [line.split(" ", 2) for line in proc.stdout.splitlines()]
        names = {r[2] for r in rows}
        for required in (".nomos42_data", ".nomos42_data/worm_ledger.sqlite3", ".nomos42_data/anchors/fim_session.key",
                         ".nomos42_data/anchors/fim_anchor.json", ".nomos42_data/anchors/active_write_lease.json"):
            self.assertIn(required, names)
        wide = [r for r in rows if (r[1] == "d" and r[0] != "0o700") or (r[1] == "f" and int(r[0], 8) & 0o077)]
        if sys.platform != "win32": self.assertEqual(wide, [])


_PRUNED_DIRS = {"tests", "governance", "node_modules", "target", "__pycache__"}


def _live_python_sources() -> list[Path]:
    """Every shipped Python source plus the two CLI scripts; staged patch copies and tests are not entry points."""
    found = [ROOT / "nomos", ROOT / "compliahead"]
    for dirpath, dirnames, filenames in os.walk(ROOT):
        rel = Path(dirpath).relative_to(ROOT)
        dirnames[:] = [d for d in dirnames if not d.startswith(".") and d not in _PRUNED_DIRS and (rel / d).as_posix() != "patches/staged"]
        found.extend(Path(dirpath) / f for f in filenames if f.endswith(".py"))
    return found


def _read_module(dotted: str) -> str | None:
    path = ROOT / (dotted.replace(".", "/") + ".py")
    return path.read_text(encoding="utf-8") if path.is_file() else None


def _is_main_guard(node: ast.stmt) -> bool:
    test = getattr(node, "test", None)
    return (
        isinstance(node, ast.If) and isinstance(test, ast.Compare) and isinstance(test.left, ast.Name) and test.left.id == "__name__"
        and any(isinstance(c, ast.Constant) and c.value == "__main__" for c in test.comparators)
    )


def _calls_umask(nodes: list[ast.AST]) -> bool:
    return any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "umask" for node in nodes for n in ast.walk(node))


def entry_point_sets_umask(source: str, read_module) -> bool:
    """True when a `__main__` entry point sets the umask at top level, in its guard, or in the function the guard calls."""
    tree = ast.parse(source)
    guards = [n for n in tree.body if _is_main_guard(n)]
    top = [n for n in tree.body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n not in guards]
    if _calls_umask([*top, *guards]):
        return True
    funcs = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    imported = {a.asname or a.name: n.module for n in tree.body if isinstance(n, ast.ImportFrom) and n.module for a in n.names}
    for name in {c.func.id for g in guards for c in ast.walk(g) if isinstance(c, ast.Call) and isinstance(c.func, ast.Name)}:
        if name in funcs:
            helpers = [funcs[c.func.id] for c in ast.walk(funcs[name]) if isinstance(c, ast.Call) and isinstance(c.func, ast.Name) and c.func.id in funcs]
            if _calls_umask([funcs[name], *helpers]):
                return True
        elif name in imported and (other := read_module(imported[name])) is not None:
            if _calls_umask([n for n in ast.parse(other).body if isinstance(n, ast.FunctionDef) and n.name == name]):
                return True
    return False


class _PortalCase(unittest.TestCase):
    TRACK = [{"x": 0.1 * (i + 1), "y": 0.5 + (0.3 if i % 2 else -0.3)} for i in range(8)]

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tdir = Path(self._tmp.name)
        srv, self.portal = create_portal_http_server(port=8765, workspace_root=self.tdir, bind_and_activate=False)
        srv.server_close()
        self.hdr = {"Host": "localhost:8765"}
        self.sign_count = 1

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _call(self, method: str, path: str, payload: dict | None = None) -> tuple[int, dict]:
        hdrs = dict(self.hdr)
        if method == "POST":
            hdrs["X-Nomos-CSRF"] = self.portal.csrf_token
        code, _, body = self.portal.dispatch_request(method, path, hdrs, json.dumps(payload).encode("utf-8") if payload is not None else b"")
        return code, json.loads(body)

    def _challenge(self, dwell_expired: bool = True) -> dict:
        ch = self._call("GET", "/api/challenge?semantic_target=PUBLISH_RELEASE")[1]["challenge"]
        if dwell_expired:
            with self.portal._challenges_lock:
                self.portal.active_challenges[ch["challenge_b64url"]]["issued_monotonic"] -= 3.0
        return ch

    def _enroll(self) -> Path:
        priv, pub, _, _ = _generate_p256_keypair_openssl(self.tdir)
        post = lambda p: self._call("POST", "/api/enroll-guardian", p)  # noqa: E731
        code, body = enroll_with_tty_approval(post, self.tdir, {"credential_id": "cred-18", "public_key_spki_pem": pub})
        self.assertEqual(code, 200, body)
        return priv

    def _submission(self, ch: dict, priv: Path, **overrides: object) -> dict:
        origin = "http://localhost:8765"
        assertion = _build_signed_webauthn_assertion(priv, "cred-18", ch["challenge_b64url"], "localhost", origin, 0x05, self.sign_count, self.tdir)
        self.sign_count += 1
        body = {
            "challenge_b64url": ch["challenge_b64url"],
            "liveness_path": "CAMERALESS",
            "human_dwell_ms": 3000.0,
            "webauthn_assertion": assertion,
            "audio_evidence": {"mode": "LIVE_WEBAUDIO", "audio_rms_series": [0.01, 0.2, 0.05, 0.3, 0.02, 0.25, 0.04, 0.18]},
            "observed_orb_track": [{"x": p["x"], "y": p["y"]} for p in ch["orb_trajectory"]],
        }
        body.update(overrides)
        return body


class TestCameralessPortal(_PortalCase):
    def test_full_path_passes_and_states_what_was_not_measured(self) -> None:
        priv, ch = self._enroll(), self._challenge()
        code, verdict = self._call("POST", "/api/verify-quorum", self._submission(ch, priv))
        self.assertEqual(code, 200, verdict)
        self.assertEqual(verdict["liveness_tier"], "CAMERALESS")
        self.assertFalse(verdict["face_liveness_measured"])
        self.assertFalse(verdict["lip_sync_measured"])
        self.assertFalse(verdict["spoken_phrase_recognized"])
        status = self._call("GET", "/api/challenge-status?challenge_id=" + ch["challenge_b64url"])[1]
        self.assertEqual(status["status"], "VERIFIED")

    def test_cameraless_pass_reports_only_and_leaves_ticket_unapproved(self) -> None:
        from unittest import mock

        priv = self._enroll()
        ch = self._call("GET", "/api/challenge?semantic_target=PUBLISH_RELEASE&ticket_id=TKT-CAMERALESS01")[1]["challenge"]
        with self.portal._challenges_lock:
            self.portal.active_challenges[ch["challenge_b64url"]]["issued_monotonic"] -= 3.0
        self.assertTrue((self.portal._data_dir() / "worm_ledger.sqlite3").is_file())
        with mock.patch("apps.verification.portal_server.PersistentWormLedgerFIM") as ledger_cls:
            ledger_cls.return_value.approve_stepup_ticket.return_value = "f" * 64
            code, verdict = self._call("POST", "/api/verify-quorum", self._submission(ch, priv))
        self.assertEqual(code, 200, verdict)
        self.assertTrue(verdict["quorum_verified"])
        self.assertTrue(verdict["server_dwell_enforced"])
        self.assertFalse(verdict["worm_ticket_approved"])
        self.assertTrue(verdict["advisory_only"])
        self.assertEqual(verdict["ticket_approval"], "REPORT_ONLY_CAMERALESS")
        self.assertRegex(verdict["approve_command"], r"compliahead['\"]? approve TKT-CAMERALESS01")
        self.assertNotIn("worm_ticket_approved_sig", verdict)
        ledger_cls.return_value.approve_stepup_ticket.assert_not_called()
        status = self._call("GET", "/api/challenge-status?challenge_id=" + ch["challenge_b64url"])[1]
        self.assertIn("report only", status["detail"])

    def test_each_gate_refuses_on_its_own(self) -> None:
        priv = self._enroll()
        cases = {
            "RMS_ENERGY_GATE": {"audio_evidence": {"mode": "LIVE_WEBAUDIO", "audio_rms_series": [0.1] * 8}},
            "ORB_OR_COMPANION_RECEIPT_GATE": {"observed_orb_track": [{"x": 0.5, "y": 0.5}] * 8},
            "HARDWARE_WEBAUTHN_REQUIRED": {"webauthn_assertion": {}},
        }
        for gate, override in cases.items():
            with self.subTest(gate=gate):
                ch = self._challenge()
                code, verdict = self._call("POST", "/api/verify-quorum", self._submission(ch, priv, **override))
                self.assertEqual(code, 403)
                self.assertEqual(verdict["failed_gate"], gate)

    def test_dwell_gate_and_replay_are_server_side(self) -> None:
        priv = self._enroll()
        fresh = self._challenge(dwell_expired=False)
        code, verdict = self._call("POST", "/api/verify-quorum", self._submission(fresh, priv))
        self.assertEqual((code, verdict["failed_gate"]), (403, "COGNITIVE_DWELL_GATE"))
        self.assertEqual(self._call("POST", "/api/verify-quorum", self._submission(fresh, priv))[0], 400)

    def test_simulated_audio_is_refused(self) -> None:
        self.assertFalse(verify_rms_energy({"mode": "SIMULATED_DEMO_FALLBACK", "audio_rms_series": [0.1, 0.2] * 4})["verified"])
        self.assertFalse(verify_orb_trace(self.TRACK[:3], self.TRACK)["verified"])
        self.assertTrue(verify_orb_trace(self.TRACK, self.TRACK)["verified"])

    def test_qr_handoff_joins_without_consuming_and_refuses_unknown(self) -> None:
        minted = self._call("GET", "/api/challenge?semantic_target=PUBLISH_RELEASE")[1]
        self.assertIn("challenge_id=" + minted["challenge"]["challenge_b64url"], minted["pairing_url"])
        joined = self._call("GET", "/api/challenge?challenge_id=" + minted["challenge"]["challenge_b64url"])[1]
        self.assertTrue(joined["joined_existing_challenge"])
        self.assertEqual(joined["challenge"]["challenge_b64url"], minted["challenge"]["challenge_b64url"])
        self.assertEqual(self._call("GET", "/api/challenge-status?challenge_id=" + minted["challenge"]["challenge_b64url"])[1]["status"], "PENDING")
        self.assertEqual(self._call("GET", "/api/challenge?challenge_id=unknown")[0], 404)

    def test_pkpass_download_serves_minted_bytes(self) -> None:
        code, data = self._call("POST", "/api/wallet-pass", {})
        self.assertEqual(code, 200, data)
        dl_code, hdrs, body = self.portal.dispatch_request("GET", data["pkpass_download_url"], self.hdr)
        self.assertEqual(dl_code, 200)
        self.assertEqual(hdrs["Content-Type"], "application/vnd.apple.pkpass")
        self.assertEqual(hashlib.sha256(body).hexdigest(), data["pkpass_sha256"])
        self.assertEqual(self.portal.dispatch_request("GET", "/api/wallet-pass.pkpass?serial=none", self.hdr)[0], 404)

    def test_companion_receipt_route_verifies_a_real_signature_and_never_approves(self) -> None:
        from apps.verification.companion_receipt_verifier import canonical_companion_transcript

        priv, ch = self._enroll(), self._challenge()
        diff = "a" * 64
        msg = self.tdir / "m.bin"
        msg.write_bytes(canonical_companion_transcript(ch["challenge_b64url"], "", diff, ch["confirm_code"], 3000))
        sig = subprocess.run([(os.environ.get("NOMOS42_OPENSSL_PATH") or shutil.which("openssl") or "/usr/bin/openssl"), "dgst", "-sha256", "-sign", str(priv), str(msg)], stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=True).stdout
        receipt = {
            "challenge_b64url": ch["challenge_b64url"], "credential_id": "cred-18", "ticket_id": "", "diff_sha256": diff, "selected_code": ch["confirm_code"],
            "dwell_ms": 3000, "signature_b64url": base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii"),
        }
        code, out = self._call("POST", "/api/companion-receipt", receipt)
        self.assertEqual(code, 200, out)
        self.assertTrue(out["receipt_verified"])
        self.assertFalse(out["worm_ticket_approved"])

    def test_the_server_issues_the_confirm_code_and_a_joining_device_sees_only_candidates(self) -> None:
        for _ in range(40):
            ch = generate_multimodal_challenge(semantic_target="T", ticket_id="")
            cands = ch["confirm_candidates"]
            self.assertEqual(len(set(cands)), 3)
            self.assertIn(ch["confirm_code"], cands)
            self.assertTrue(all(isinstance(c, int) and 10 <= c <= 99 for c in cands), cands)
        minted = self._challenge()
        code, joined = self._call("GET", "/api/challenge?challenge_id=" + minted["challenge_b64url"])
        self.assertEqual(code, 200, joined)
        self.assertNotIn("confirm_code", joined["challenge"])
        self.assertEqual(joined["challenge"]["confirm_candidates"], minted["confirm_candidates"])

    def test_a_receipt_signed_over_the_wrong_code_is_refused(self) -> None:
        from apps.verification.companion_receipt_verifier import canonical_companion_transcript

        priv, ch = self._enroll(), self._challenge()
        wrong = next(c for c in ch["confirm_candidates"] if c != ch["confirm_code"])
        msg = self.tdir / "w.bin"
        msg.write_bytes(canonical_companion_transcript(ch["challenge_b64url"], "", "a" * 64, wrong, 3000))
        sig = subprocess.run([(os.environ.get("NOMOS42_OPENSSL_PATH") or shutil.which("openssl") or "/usr/bin/openssl"), "dgst", "-sha256", "-sign", str(priv), str(msg)], stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=True).stdout
        receipt = {
            "challenge_b64url": ch["challenge_b64url"], "credential_id": "cred-18", "ticket_id": "", "diff_sha256": "a" * 64, "selected_code": wrong,
            "dwell_ms": 3000, "signature_b64url": base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii"),
        }
        code, out = self._call("POST", "/api/companion-receipt", receipt)
        self.assertFalse(out["receipt_verified"], out)
        self.assertEqual(out["reason"], "CONFIRM_CODE_MISMATCH")


class TestGuardianEnrollmentGate(_PortalCase):
    """Every guardian, the first included, is pinned only after a ticket bound to its key is approved at the TTY."""

    def _pub(self) -> str:
        return _generate_p256_keypair_openssl(self.tdir)[1]

    def _post_enroll(self, pub: str, cred: str = "cred-g", ticket: str = "") -> tuple[int, dict]:
        body = {"credential_id": cred, "public_key_spki_pem": pub, **({"stepup_ticket_id": ticket} if ticket else {})}
        return self._call("POST", "/api/enroll-guardian", body)

    def _pending(self) -> list[dict]:
        return [t for t in PersistentWormLedgerFIM(self.tdir).list_pending_tickets() if t["semantic_target"] == "enroll-guardian"]

    def _approve(self, ticket: str) -> None:
        with unittest.mock.patch("engine.stepup_review._now_ns", side_effect=lambda: time.time_ns() + 2_000_000_000):
            PersistentWormLedgerFIM(self.tdir).approve_stepup_ticket(ticket, "enroll-guardian", 2000.0)

    def test_first_guardian_needs_an_approved_ticket_bound_to_its_key(self) -> None:
        pub = self._pub()
        code, body = self._post_enroll(pub)
        self.assertEqual((code, body["error"]), (403, "GUARDIAN_ENROLLMENT_STEPUP_REQUIRED"))
        self.assertEqual(self.portal.guardian_store.count_guardians(), 0)
        ticket = body["stepup_ticket_id"]
        self.assertRegex(body["approve_command"], rf"compliahead['\"]? approve {re.escape(ticket)}")
        self.assertEqual([(t["ticket_id"], t["diff_sha256"]) for t in self._pending()], [(ticket, body["public_key_sha256"])])
        self.assertEqual(self._post_enroll(pub)[1]["stepup_ticket_id"], ticket)
        self.assertEqual(len(self._pending()), 1)
        self.assertEqual(self._post_enroll(pub, ticket=ticket)[0], 403)
        self._approve(ticket)
        code_ok, out = self._post_enroll(pub, ticket=ticket)
        self.assertEqual(code_ok, 200, out)
        self.assertEqual(self.portal.guardian_store.count_guardians(), 1)

    def test_an_approved_ticket_does_not_enroll_a_different_key(self) -> None:
        ticket = self._post_enroll(self._pub())[1]["stepup_ticket_id"]
        self._approve(ticket)
        code, body = self._post_enroll(self._pub(), cred="cred-b", ticket=ticket)
        self.assertEqual(code, 403, body)
        self.assertNotEqual(body["stepup_ticket_id"], ticket)
        self.assertEqual(self.portal.guardian_store.count_guardians(), 0)

    def test_invalid_key_is_refused_before_any_ticket_is_spooled(self) -> None:
        code, body = self._post_enroll("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----")
        self.assertEqual(code, 400, body)
        self.assertEqual(self._pending(), [])

    def test_ticket_text_shown_at_the_tty_has_no_control_characters(self) -> None:
        self._post_enroll(self._pub(), cred="cred\x1b[2J\x07x")
        summary = self._pending()[0]["action_summary"]
        self.assertFalse(any(ord(ch) < 32 for ch in summary), summary)

    def test_pending_enrollment_tickets_are_capped_but_a_known_key_keeps_its_ticket(self) -> None:
        first = self._pub()
        first_ticket = self._post_enroll(first, cred="c0")[1]["stepup_ticket_id"]
        for i in range(1, 8):
            self.assertEqual(self._post_enroll(self._pub(), cred=f"c{i}")[0], 403)
        code, body = self._post_enroll(self._pub(), cred="c-over")
        self.assertEqual((code, body["error"]), (429, "TOO_MANY_PENDING_ENROLLMENT_TICKETS"))
        self.assertEqual(len(self._pending()), 8)
        self.assertEqual(self._post_enroll(first, cred="c0")[1]["stepup_ticket_id"], first_ticket)

    def test_unapproved_tickets_stop_counting_after_the_window_so_enrollment_is_never_blocked_for_good(self) -> None:
        for i in range(8):
            self._post_enroll(self._pub(), cred=f"c{i}")
        self.assertEqual(self._post_enroll(self._pub(), cred="c-over")[0], 429)
        later = time.time_ns() + ENROLLMENT_TICKET_WINDOW_NS + 1
        key_sha = guardian_key_sha256(self._pub())
        code, body = require_enrollment_approval(self.tdir, "c-later", key_sha, "", now_ns=later)
        self.assertEqual((code, body["error"]), (403, "GUARDIAN_ENROLLMENT_STEPUP_REQUIRED"))
        self.assertEqual(len(self._pending()), 9)

    def test_a_symlinked_anchors_dir_gets_a_reply_and_pins_nothing(self) -> None:
        pub = self._pub()
        ticket = self._post_enroll(pub)[1]["stepup_ticket_id"]
        self._approve(ticket)
        anchors = self.tdir / ".nomos42_data" / "anchors"
        moved = self.tdir / "anchors_elsewhere"
        anchors.rename(moved)
        os.symlink(moved, anchors)
        code, body = self._post_enroll(pub, ticket=ticket)
        self.assertEqual(code, 503, body)
        self.assertTrue(body["error"].startswith("GUARDIAN_STORE_UNAVAILABLE"))
        self.assertFalse((moved / "enrolled_guardians.json").exists())

    def test_a_ticket_approved_for_another_target_does_not_enroll_the_key(self) -> None:
        pub = self._pub()
        key_sha = guardian_key_sha256(pub)
        ledger = PersistentWormLedgerFIM(self.tdir)
        other = ledger.spool_stepup_ticket("Export evidence pack", key_sha, "consequential-action")
        with unittest.mock.patch("engine.stepup_review._now_ns", side_effect=lambda: time.time_ns() + 2_000_000_000):
            ledger.approve_stepup_ticket(other, "consequential-action", 2000.0)
        self.assertTrue(ledger.is_ticket_approved(other, key_sha))
        code, body = self._post_enroll(pub, ticket=other)
        self.assertEqual((code, body["error"]), (403, "GUARDIAN_ENROLLMENT_STEPUP_REQUIRED"), body)
        self.assertNotEqual(body["stepup_ticket_id"], other)
        self.assertEqual(self.portal.guardian_store.count_guardians(), 0)

    def test_approve_command_runs_the_real_launcher_and_quotes_the_ticket(self) -> None:
        cmd = approve_command(self.tdir, "TKT-1;touch /tmp/nomos-x $(id)")
        lex = shlex.shlex(cmd, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        words = list(lex)
        self.assertEqual(words[0], f"COMPLIAHEAD_ROOT={self.tdir}")
        self.assertEqual(words[1:3], [_approve_python_executable(), "-I"])
        self.assertTrue(Path(words[1]).is_file(), words[1])
        self.assertTrue(Path(words[3]).is_file(), words[3])
        self.assertEqual(Path(words[3]).name, "compliahead")
        self.assertEqual(words[4:], ["approve", "TKT-1;touch /tmp/nomos-x $(id)"])


@unittest.skipUnless(shutil.which("kotlinc") and shutil.which("java"), "kotlinc and java are required")
class TestKotlinCompanionTranscriptParity(unittest.TestCase):
    """Runs the Wear OS companion's own transcript code (extracted verbatim from the .kt) and compares it with Python."""

    KT = "apps/verification/wearos/NomosWatchApprovalActivity.kt"
    CASES = (
        ("chä_1", "TKT-1", "a" * 64, 7, 3000),
        ("c", "", "", 0, 1500),
        ("x\U0001F600y", "\U0001F3AB-1", "a" * 64, 7, 3000),
        ("a|5:b", "b|1:c", "a" * 64, 1, 1600),
        ("chal", "T" * 300, "a" * 64, 99, 9999999999),
        ("chal", "é" * 300, "a" * 64, 7, 3000),
    )

    def test_kotlin_transcript_matches_the_python_transcript_byte_for_byte(self) -> None:
        text = (ROOT / self.KT).read_text(encoding="utf-8")
        helper = re.search(r"private fun lengthPrefixed\(value: String\): String = [^\n]+", text)
        block = re.search(r"val canonicalTranscript = listOf\(.*?\)\.joinToString\(\"\|\"\)", text, re.S)
        self.assertIsNotNone(helper, "lengthPrefixed moved or changed shape in the Kotlin file")
        self.assertIsNotNone(block, "the canonicalTranscript expression moved or changed shape in the Kotlin file")

        def lit(value: str) -> str:
            # \uXXXX escapes keep the scratch source pure ASCII; a surrogate pair is two UTF-16 units.
            units = value.encode("utf-16-le")
            return '"' + "".join(f"\\u{int.from_bytes(units[i:i + 2], 'little'):04x}" for i in range(0, len(units), 2)) + '"'

        calls = "\n".join(
            f'    println(canonical({lit(c)}, {lit(t)}, {lit(d)}, {code}, {dwell}L).joinToString("") {{ "%02x".format(it) }})'
            for c, t, d, code, dwell in self.CASES
        )
        source = (
            helper.group(0).replace("private fun", "fun", 1) + "\n"
            "fun canonical(challengeB64url: String, ticketId: String, diffSha256: String, selectedCode: Int, dwellMs: Long): ByteArray {\n"
            f"    {block.group(0)}\n"
            "    return canonicalTranscript.toByteArray(Charsets.UTF_8)\n}\n"
            f"fun main() {{\n{calls}\n}}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            src, jar = Path(tmp) / "parity.kt", Path(tmp) / "parity.jar"
            src.write_text(source, encoding="utf-8")
            build = subprocess.run([shutil.which("kotlinc") or "kotlinc", str(src), "-include-runtime", "-d", str(jar)], capture_output=True, text=True, timeout=600, check=False, cwd=tmp)
            self.assertEqual(build.returncode, 0, build.stderr[-2000:])
            run = subprocess.run([shutil.which("java") or "java", "-jar", str(jar)], capture_output=True, text=True, timeout=120, check=False, cwd=tmp)
        self.assertEqual(run.returncode, 0, run.stderr[-2000:])
        want = [canonical_companion_transcript(*case).hex() for case in self.CASES]
        self.assertEqual(run.stdout.split(), want)


@unittest.skipUnless(shutil.which("swift"), "swift is required")
class TestCompanionTranscriptParity(unittest.TestCase):
    SWIFT = (
        "apps/verification/ios_companion/NomosMobileApp.swift",
        "apps/verification/watchos/NomosWatchApp.swift",
        "apps/verification/macos_desktop/NomosVerifierApp.swift",
    )

    def test_swift_copies_match_the_python_transcript_byte_for_byte(self) -> None:
        pattern = re.compile(r"private func canonicalCompanionTranscript\(.*?\n}\n", re.S)
        blocks = [pattern.search((ROOT / p).read_text(encoding="utf-8")).group(0) for p in self.SWIFT]
        self.assertEqual(len(set(blocks)), 1, "the Swift copies of the transcript have drifted apart")
        call = 'canonicalCompanionTranscript(challengeB64url: "chä_1", ticketId: "TKT-1", diffSha256: String(repeating: "a", count: 64), selectedCode: 7, dwellMs: 3000)'
        script = "import Foundation\n" + blocks[0].replace("private func", "func", 1) + f'print({call}.map {{ String(format: "%02x", $0) }}.joined())\n'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "parity.swift"
            path.write_text(script, encoding="utf-8")
            env = {**os.environ, "CLANG_MODULE_CACHE_PATH": tmp}
            proc = subprocess.run(["swift", str(path)], capture_output=True, text=True, timeout=300, check=False, cwd=tmp, env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        expected = canonical_companion_transcript("chä_1", "TKT-1", "a" * 64, 7, 3000).hex()
        self.assertEqual(proc.stdout.strip().splitlines()[-1], expected)

    def test_ios_shows_the_gate_approve_command_and_refuses_other_programs(self) -> None:
        text = (ROOT / self.SWIFT[0]).read_text(encoding="utf-8")
        pattern = re.search(r'private let approveCommandPattern = .*?\\\\z"', text, re.S)
        helper = re.search(r"private func matches\(.*?\n}\n", text, re.S)
        self.assertIsNotNone(pattern, "approveCommandPattern moved or changed shape in the iOS file")
        self.assertIsNotNone(helper, "matches() moved or changed shape in the iOS file")
        cases = [
            (approve_command(ROOT, "TKT-0123456789AB"), True),
            (approve_command(Path("/Users/me/My Project"), "TKT-0123456789AB"), True),
            ("COMPLIAHEAD_ROOT=/x compliahead approve TKT-1", True),
            (approve_command(ROOT, "TKT-1;id"), False),
            ("COMPLIAHEAD_ROOT=/x /bin/rm -I /x/compliahead approve TKT-1", False),
            ("COMPLIAHEAD_ROOT=/x$(id) compliahead approve TKT-1", False),
            ("COMPLIAHEAD_ROOT=/x compliahead approve TKT-1\n", False),
        ]
        lit = lambda s: '"' + "".join(f"\\u{{{ord(ch):x}}}" for ch in s) + '"'  # noqa: E731
        calls = "".join(f"print(matches({lit(cmd)}, approveCommandPattern))\n" for cmd, _ in cases)
        script = "import Foundation\n" + pattern.group(0) + "\n" + helper.group(0) + calls
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "approve_command.swift"
            path.write_text(script, encoding="utf-8")
            env = {**os.environ, "CLANG_MODULE_CACHE_PATH": tmp}
            proc = subprocess.run(["swift", str(path)], capture_output=True, text=True, timeout=300, check=False, cwd=tmp, env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        self.assertEqual(proc.stdout.split(), [str(ok).lower() for _, ok in cases])


@unittest.skipUnless(shutil.which("node") or Path("/opt/homebrew/bin/node").exists(), "node is required")
class TestDomExecution(_StudioCase):
    def _run(self, scenario: str, path: str, scripts: list[Path], page: Path = STATIC / "index.html", base: str = "") -> dict:
        node = shutil.which("node") or "/opt/homebrew/bin/node"
        spec = {"scenario": scenario, "path": path, "base": base or self.live.base, "tree": _page_tree(page), "scripts": [str(s) for s in scripts]}
        proc = subprocess.run([node, "-e", NODE_HARNESS], input=json.dumps(spec), capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr[-1500:])
        report = json.loads(proc.stdout)
        self.assertEqual(report["errors"], [], report)
        return report

    STUDIO_SCRIPTS = [PWA / "cameraless.js", STATIC / "sensor_sdk.js", STATIC / "onboarding.js", STATIC / "app.js", STATIC / "organizer_detail.js", STATIC / "studio_wiring.js"]

    def test_view2_reflects_onboarding_and_runs_inspect_diff_apply_cpu(self) -> None:
        self.live.post("/api/autopilot/onboarding-state", {"state": {"scale": "enterprise", "surface": "saas_api", "regions": ["eu", "us"], "cpu_mode": "all_cores", "slide": 2}})
        self.live.post("/api/autopilot/scan-now", {"cpu_mode": "all_cores"})
        r = self._run("organizer", "/?view=organizer", self.STUDIO_SCRIPTS)
        self.assertTrue(r["organizerVisible"])
        self.assertIn("Enterprise", r["teamPill"])
        self.assertIn("Markets:", r["marketsPill"])
        self.assertIn("Enterprise", r["advSummary"])
        self.assertEqual(r["tierSelect"], "enterprise")
        self.assertIn("Inclusion proof verifies: true", r["detailMeta"])
        self.assertGreater(r["detailBodyLength"], 0)
        self.assertTrue(r["applied"].startswith("Applied to"))
        self.assertIn("balanced", r["cpuStatus"])
        self.assertTrue(r["rescanStarted"])
        _, saved = self.live.get("/api/autopilot/status")
        self.assertEqual(saved["service"]["cpu_mode"], "balanced")
        self.assertEqual(saved["organizer"]["cpu_mode"], "balanced")
        self.assertEqual(saved["organizer"]["cpu_thread_budget"], saved["service"]["allocated_cpu_cores"])
        self.assertEqual(saved["organizer"]["cpu_threads_used"], 1)

    def test_tab_param_routes_to_view3_tab3_and_runs_a_real_shield(self) -> None:
        # Only a returning user goes straight to Advanced from the old extension link.
        status, *_ = self.live.post("/api/autopilot/onboard-install", {"watch_scope": "all_files", "regions": ["us"]})
        self.assertEqual(status, 200)
        r = self._run("shields", "/?tab=shields", self.STUDIO_SCRIPTS)
        self.assertTrue(r["shieldsTabActive"])
        self.assertTrue(r["advancedVisible"])
        self.assertEqual(r["shieldRows"], len(exported_shield_callables()))
        self.assertEqual(r["runButtons"], list_shields()["runnable_count"])
        self.assertTrue(r["shieldOutput"]["ok"], r["shieldOutput"])

    def test_verify_deep_link_tab_routes_to_tab4_and_incomplete_quorum_is_not_submitted(self) -> None:
        r = self._run("quorumTab", "/?tab=tab-verify", self.STUDIO_SCRIPTS)
        self.assertTrue(r["quorumTabActive"])
        self.assertIn("passkey assertion", r["verdictLog"])
        self.assertIn("waiting", r["handoff"])

    def test_tab5_postmessage_dispatches_json_rpc_and_refuses_other_sources(self) -> None:
        r = self._run("mcp", "/?tab=inchat", self.STUDIO_SCRIPTS)
        self.assertEqual(r["rpcReply"]["id"], 7)
        self.assertTrue(r["rpcReply"]["result"]["tools"])
        self.assertEqual(r["repliesAfterForged"], 0)

    def test_pwa_joins_the_challenge_from_the_qr_link(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        port = _free_port()
        srv, portal = create_portal_http_server(port=port, workspace_root=Path(tmp.name))
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        base = f"http://localhost:{port}"
        code, _, body = portal.dispatch_request("GET", "/api/challenge?semantic_target=PUBLISH_RELEASE", {"Host": f"localhost:{port}"})
        self.assertEqual(code, 200)
        ch = json.loads(body)["challenge"]
        r = self._run("pwa", "/pwa/index.html?challenge_id=" + ch["challenge_b64url"], [PWA / "cameraless.js", PWA / "pwa.js"], PWA / "index.html", base)
        self.assertIn(ch["semantic_target"], r["statusLog"])
        with portal._challenges_lock:
            self.assertIn(ch["challenge_b64url"], portal.active_challenges)
        bad = self._run("pwa", "/pwa/index.html?challenge_id=unknown", [PWA / "cameraless.js", PWA / "pwa.js"], PWA / "index.html", base)
        self.assertNotIn("PUBLISH_RELEASE", bad["statusLog"])

    def test_os_layer_v5_loads_live_merkle_diff_cpu_and_ceremony_guards(self) -> None:
        self.live.post("/api/autopilot/scan-now", {})
        r = self._run("osLayer", "/os-layer?host=tauri", [STATIC / "sensor_sdk.js", STATIC / "os_layer.js"], STATIC / "os_layer.html")
        self.assertEqual(r["hostMode"], "tauri-native")
        self.assertIn("Loopback live", r["liveBadge"])
        self.assertIn("proof_verifies=true", r["merkle"])
        self.assertGreater(r["docExcerptLen"], 0)
        self.assertIn("Staged SHA-256:", r["diffSha"])
        self.assertIn("Eco (balanced)", r["guardianMeta"])
        self.assertEqual(self.live.get("/api/autopilot/status")[1]["service"]["cpu_mode"], "balanced")
        self.assertIn("CONFIRM_CODE_MISMATCH", r["mismatchMsg"])
        self.assertEqual(r["mismatchPill"], "blocked")
        self.assertIn("ARTIFACT_OR_POLICY_CHANGED", r["mutateMsg"])
        self.assertIn("NOT_CLAIMED", r["receiptJson"])
        self.assertIn("File hashes match the manifest.", r["auditorSummary"])
        self.assertIn("Frameworks have not been assessed", r["auditorSummary"])
        self.assertEqual(dict(r["sectionRows"]), {
            name: "Draft sections present" for name in
            ("ISO/IEC 42001", "EU AI Act Annex IV", "GDPR Art. 30 RoPA", "NIST OSCAL Assessment Results", "Software inventory")
        })
        self.assertIn("Soundex", r["brandIpa"])


SDK_ENROLL_HARNESS = r"""
const fs = require("fs"), vm = require("vm");
const file = process.argv[1];
let creates = 0;
const posts = [];
const pending = { status: 403, body: { error: "GUARDIAN_ENROLLMENT_STEPUP_REQUIRED", stepup_ticket_id: "TKT-ENROLL1",
  approve_command: "COMPLIAHEAD_ROOT=/w compliahead approve TKT-ENROLL1", public_key_sha256: "ab".repeat(32) } };
const enrolled = { status: 200, body: { enrolled: "cred-x", attestation_verified: false } };
const replies = [pending, pending, enrolled, enrolled];
const win = {
  location: { hostname: "localhost", port: "8432" },
  btoa: (s) => Buffer.from(s, "binary").toString("base64"),
  crypto: { getRandomValues: (a) => a },
  PublicKeyCredential: function () {},
  addEventListener() {},
};
const nav = { credentials: { create: async () => { creates++; return { id: "cred-x", response: { getPublicKey: () => new Uint8Array(91).buffer } }; } } };
win.navigator = nav;
const ctx = { window: win, navigator: nav, console, Uint8Array, JSON, Promise, Math, Object, String, Buffer,
  document: { readyState: "complete", getElementById: () => null, addEventListener() {} },
  fetch: async (u, o) => { posts.push({ url: String(u), body: JSON.parse(o.body) }); const r = replies.shift(); return { status: r.status, json: async () => r.body }; } };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(file, "utf8"), ctx, { filename: file });
(async () => {
  const out = [];
  for (let i = 0; i < 4; i++) out.push(await win.CompliAheadSensorSDK.registerHardwarePasskey("localhost", "tok"));
  process.stdout.write(JSON.stringify({ creates, posts, out }));
})().catch((e) => { process.stderr.write(String(e && e.stack)); process.exit(1); });
"""


@unittest.skipUnless(shutil.which("node") or Path("/opt/homebrew/bin/node").exists(), "node is required")
class TestSdkEnrollmentAwaitsTtyApproval(unittest.TestCase):
    def test_pending_key_is_resubmitted_with_its_ticket_and_not_recreated(self) -> None:
        node = shutil.which("node") or "/opt/homebrew/bin/node"
        proc = subprocess.run([node, "-e", SDK_ENROLL_HARNESS, str(STATIC / "sensor_sdk.js")], capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr[-1500:])
        r = json.loads(proc.stdout)
        first, waiting, done, fresh = r["out"]
        self.assertTrue(first["awaiting_tty_approval"])
        self.assertFalse(first["enrolled"])
        self.assertIn("compliahead approve TKT-ENROLL1", first["approve_command"])
        self.assertEqual(first["public_key_sha256"], "ab" * 32)
        self.assertTrue(waiting["awaiting_tty_approval"])
        self.assertTrue(done["enrolled"])
        self.assertTrue(fresh["enrolled"])
        # One passkey for the three calls of one enrollment; a new one only after success cleared the pending state.
        self.assertEqual(r["creates"], 2)
        bodies = [p["body"] for p in r["posts"]]
        self.assertNotIn("stepup_ticket_id", bodies[0])
        self.assertEqual([b.get("stepup_ticket_id") for b in bodies[1:3]], ["TKT-ENROLL1", "TKT-ENROLL1"])
        self.assertNotIn("stepup_ticket_id", bodies[3])
        self.assertEqual({b["public_key_spki_pem"] for b in bodies[:3]}, {bodies[0]["public_key_spki_pem"]})
        self.assertTrue(all(p["url"] == "/api/enroll-guardian" for p in r["posts"]))


class TestStaticContracts(unittest.TestCase):
    NEW_JS = ["organizer_detail.js", "studio_wiring.js", "auditor.js", "surfaces.js", "c2pa_sandbox.js", "os_layer.js"]

    def test_no_style_or_html_sinks_and_no_fabricated_values_remain(self) -> None:
        sink = "inner" + "HTML"
        atlas = ROOT / "apps/architecture_atlas"
        files = (
            [STATIC / n for n in self.NEW_JS]
            + [STATIC / "app.js", STATIC / "onboarding.js", STATIC / "sensor_sdk.js", PWA / "pwa.js", PWA / "cameraless.js"]
            + [atlas / "optical_glass_v5.js", atlas / "optical_glass_v1.js", atlas / "decision_studio.js"]
        )
        for path in files:
            text = path.read_text(encoding="utf-8")
            with self.subTest(path=path.name):
                self.assertNotIn(sink, text)
                self.assertNotIn(".style.", text)
                self.assertNotIn("SIMULATED_DEMO_FALLBACK", text)
                self.assertNotIn("bW9jay", text)
                self.assertNotIn("recognized_transcript", text)
        self.assertNotIn("34 of 34", (STATIC / "widget.html").read_text(encoding="utf-8"))
        self.assertNotIn("43/43", (STATIC / "index.html").read_text(encoding="utf-8"))

    def test_deep_link_view_and_tab_navigation_paths(self) -> None:
        self.assertEqual(studio_navigation_path(parse_and_validate_deep_link("compliahead://studio?view=organizer")), "/?view=organizer")
        self.assertEqual(studio_navigation_path(parse_and_validate_deep_link("compliahead://studio?view=os-layer")), "/os-layer?host=tauri")
        self.assertEqual(studio_navigation_path(parse_and_validate_deep_link("compliahead://studio?tab=shields")), "/?tab=shields")
        with self.assertRaises(ValueError):
            parse_and_validate_deep_link("compliahead://studio?view=elsewhere")
        main_rs = (ROOT / "apps/desktop_shell/src-tauri/src/main.rs").read_text(encoding="utf-8")
        self.assertIn('parsed.get("navigation_path")', main_rs)
        self.assertIn("win.navigate(url)", main_rs)
        self.assertIn("compliahead-os-popover", main_rs)
        tauri_conf = json.loads((ROOT / "apps/desktop_shell/tauri.conf.json").read_text(encoding="utf-8"))
        labels = {w["label"]: w for w in tauri_conf["app"]["windows"]}
        self.assertIn("compliahead-os-popover", labels)
        self.assertFalse(labels["compliahead-os-popover"]["decorations"])
        self.assertTrue(labels["compliahead-os-popover"]["transparent"])

    def test_browser_popup_links_to_view2_and_keeps_network_closed(self) -> None:
        popup = (ROOT / "platforms/browser_extension/popup.html").read_text(encoding="utf-8")
        self.assertIn('href="http://localhost:8432/?view=organizer"', popup)
        self.assertIn('href="http://localhost:8432/os-layer"', popup)
        self.assertIn("connect-src 'none'", popup)
        manifest = json.loads((ROOT / "platforms/browser_extension/manifest.chrome.json").read_text(encoding="utf-8"))
        self.assertNotIn("host_permissions", manifest)

    def test_vscode_commands_are_declared_and_registered(self) -> None:
        pkg = json.loads((ROOT / "platforms/vscode_extension/package.json").read_text(encoding="utf-8"))
        declared = {c["command"] for c in pkg["contributes"]["commands"]}
        ext = (ROOT / "platforms/vscode_extension/extension.js").read_text(encoding="utf-8")
        for command in ("compliahead.openAuditBinder", "compliahead.reviewStagedFix", "compliahead.openOsLayer"):
            self.assertIn(command, declared)
            self.assertIn(f'registerCommand("{command}"', ext)

    def test_companions_submit_receipts_and_kotlin_uses_a_crypto_object(self) -> None:
        for rel in ("watchos/NomosWatchApp.swift", "macos_desktop/NomosVerifierApp.swift", "ios_companion/NomosMobileApp.swift"):
            text = (ROOT / "apps/verification" / rel).read_text(encoding="utf-8")
            with self.subTest(companion=rel):
                self.assertIn("URLSession.shared", text)
                self.assertIn("api/companion-receipt", text)
                self.assertIn('"COMPLIAHEAD-COMPANION-V1"', text)
        kotlin = (ROOT / "apps/verification/wearos/NomosWatchApprovalActivity.kt").read_text(encoding="utf-8")
        self.assertIn("BiometricPrompt.CryptoObject(prepared)", kotlin)
        self.assertIn("result.cryptoObject?.signature", kotlin)
        self.assertNotIn("initSign(entry.privateKey)\n            update", kotlin)

    def test_tauri_config_copies_differ_only_in_relative_frontend_path(self) -> None:
        outer = json.loads((ROOT / "apps/desktop_shell/tauri.conf.json").read_text(encoding="utf-8"))
        inner = json.loads((ROOT / "apps/desktop_shell/src-tauri/tauri.conf.json").read_text(encoding="utf-8"))
        self.assertEqual(inner["build"].pop("frontendDist"), "../../command_center/static")
        self.assertEqual(outer["build"].pop("frontendDist"), "../command_center/static")
        self.assertEqual(outer, inner)

    def test_python_line_limits(self) -> None:
        over = []
        for base in ("apps", "bootstrap", "platforms", "readiness", "shields"):
            for path in (ROOT / base).rglob("*.py"):
                with path.open(encoding="utf-8") as fh:
                    count = sum(1 for _ in fh)
                if count > 380:
                    over.append((str(path.relative_to(ROOT)), count))
        self.assertEqual(over, [])


if __name__ == "__main__":
    unittest.main()
