"""
Phase 18 legacy step-up approval page (`engine/ui/localhost_approval_server.py` + `approval_portal.html`).

Agents and tools spool ticket text, so the page that approves tickets must render it as text and run only its own
nonce-tagged script. These tests serve the page from a temporary workspace, run its script in a Node VM whose DOM
refuses markup sinks, and approve one ticket through the page end to end.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
from engine.ui.localhost_approval_server import build_localhost_portal  # noqa: E402

MARKUP_SUMMARY = '<img src=x onerror="fetch(\'/api/approve\')"> deploy'
NONCE_RE = re.compile(r"script-src 'nonce-([A-Za-z0-9_-]+)'")

PAGE_HARNESS = r"""
const vm = require("vm");
const spec = JSON.parse(require("fs").readFileSync(0, "utf8"));
const report = { errors: [], created: [] };
let approveBody = null;
class TextNode { constructor(t) { this.t = String(t); } get textContent() { return this.t; } }
class El {
  constructor(tag) { this.tagName = tag; this.children = []; this.listeners = {}; this.attrs = {}; this.text = ""; this.className = ""; this.value = ""; this.classList = { toggle() {} }; report.created.push(tag); }
  set innerHTML(_) { throw new Error("markup sink used"); }
  set outerHTML(_) { throw new Error("markup sink used"); }
  insertAdjacentHTML() { throw new Error("markup sink used"); }
  set textContent(v) { this.text = String(v); this.children = []; }
  get textContent() { return this.text + this.children.map((c) => c.textContent).join(""); }
  append(...nodes) { for (const n of nodes) this.children.push(typeof n === "string" ? new TextNode(n) : n); }
  replaceChildren(...nodes) { this.text = ""; this.children = []; this.append(...nodes); }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); }
}
const byId = { toggleCapsBtn: new El("button"), ticketsContainer: new El("main") };
const document = { body: new El("body"), getElementById: (id) => byId[id] || null, createElement: (t) => new El(String(t).toLowerCase()), createTextNode: (t) => new TextNode(t) };
report.created = [];
const pageFetch = (u, o = {}) => {
  if (String(u) === "/api/approve") approveBody = JSON.parse(o.body);
  return fetch(new URL(String(u), spec.base), o);
};
const ctx = { document, fetch: pageFetch, setTimeout, console, JSON, String, Promise, Object, window: {} };
vm.createContext(ctx);
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
(async () => {
  try {
    vm.runInContext(spec.script, ctx);
    const main = byId.ticketsContainer;
    for (let i = 0; i < 250 && main.children.length === 0; i++) await wait(20);
    const card = main.children[0];
    if (!card) throw new Error("no ticket card rendered");
    report.cardText = card.textContent;
    const input = card.children.find((c) => c.tagName === "input");
    const button = card.children.find((c) => c.tagName === "button");
    const msg = card.children[card.children.length - 1];
    await wait(1700);
    input.value = spec.target;
    await button.listeners.click[0]();
    report.msg = msg.textContent;
    report.approveBody = approveBody;
  } catch (e) {
    report.errors.push(String(e && e.message));
  }
  process.stdout.write(JSON.stringify(report));
})();
"""


class TestLegacyApprovalPage(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ws = Path(tmp.name).resolve()
        self.ticket = PersistentWormLedgerFIM(self.ws).spool_stepup_ticket(MARKUP_SUMMARY, "a" * 64, "probe-target")
        self.server, self.state = build_localhost_portal(0, self.ws)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"

    def _request(self, path: str, headers: dict[str, str] | None = None, data: bytes | None = None) -> tuple[int, dict[str, str], str]:
        hdrs = {"Host": f"localhost:{self.port}", **(headers or {})}
        req = urllib.request.Request(self.base + path, data=data, headers=hdrs, method="POST" if data is not None else "GET")
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, dict(r.headers), r.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read().decode("utf-8")

    def _page(self) -> tuple[dict[str, str], str, str]:
        code, hdrs, html = self._request("/")
        self.assertEqual(code, 200)
        return hdrs, html, re.search(r'CSRF_TOKEN = "([^"]+)"', html).group(1)

    def test_page_runs_only_its_own_nonce_tagged_script_and_style(self) -> None:
        hdrs, html, _ = self._page()
        csp = hdrs.get("Content-Security-Policy", "")
        nonce = NONCE_RE.search(csp).group(1)
        self.assertNotIn("unsafe-inline", csp)
        self.assertIn("default-src 'none'", csp)
        self.assertIn(f"style-src 'nonce-{nonce}'", csp)
        self.assertEqual(re.findall(r'<(?:script|style) nonce="([^"]+)"', html), [nonce, nonce])
        self.assertEqual(len(re.findall(r"<script", html)), 1)
        self.assertNotIn("__NOMOS_CSP_NONCE__", html)
        self.assertNotIn("inner" + "HTML", html)
        self.assertNotEqual(nonce, NONCE_RE.search(self._page()[0]["Content-Security-Policy"]).group(1))

    def test_json_replies_carry_a_csp_without_an_inline_allowance(self) -> None:
        _, _, tok = self._page()
        code, hdrs, body = self._request("/api/tickets", {"X-Nomos-StepUp-CSRF": tok})
        self.assertEqual(code, 200)
        self.assertEqual(hdrs["Content-Security-Policy"], "default-src 'none'; frame-ancestors 'none'")
        self.assertEqual(json.loads(body)["tickets"][0]["action_summary"], MARKUP_SUMMARY)

    def test_malformed_approve_bodies_get_a_reply(self) -> None:
        _, _, tok = self._page()
        for raw in (b"{", b"[]", b'"x"'):
            code, _, body = self._request("/api/approve", {"X-Nomos-StepUp-CSRF": tok, "Content-Type": "application/json"}, raw)
            self.assertEqual(code, 400, (raw, body))

    def test_approval_reply_says_webauthn_was_not_verified(self) -> None:
        self.state.record_tickets_rendered()
        self.state.rendered_at_ns[self.ticket] -= 2_000_000_000
        with unittest.mock.patch("engine.stepup_review._now_ns", side_effect=lambda: time.time_ns() + 2_000_000_000):
            out = self.state.approve_from_portal(self.ticket, "PROBE-TARGET")
        self.assertIs(out["webauthn_verified"], False)
        self.assertNotIn("webauthn_attested", out)

    @unittest.skipUnless(shutil.which("node") or Path("/opt/homebrew/bin/node").exists(), "node is required")
    def test_markup_in_a_ticket_renders_as_text_and_a_typed_approval_goes_through(self) -> None:
        _, html, _ = self._page()
        script = re.search(r'<script nonce="[^"]+">(.*?)</script>', html, re.S).group(1)
        node = shutil.which("node") or "/opt/homebrew/bin/node"
        spec = {"script": script, "base": self.base, "target": "probe-target"}
        proc = subprocess.run([node, "-e", PAGE_HARNESS], input=json.dumps(spec), capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr[-1500:])
        r = json.loads(proc.stdout)
        self.assertEqual(r["errors"], [], r)
        self.assertIn(MARKUP_SUMMARY, r["cardText"])
        self.assertNotIn("img", r["created"])
        self.assertEqual(r["approveBody"], {"ticket_id": self.ticket, "semantic_token": "probe-target"})
        self.assertTrue(r["msg"].startswith("Approved"), r["msg"])
        self.assertEqual(PersistentWormLedgerFIM(self.ws).list_pending_tickets(), [])


if __name__ == "__main__":
    unittest.main()
