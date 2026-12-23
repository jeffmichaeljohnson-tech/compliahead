"""Red Team regression tests for Autopilot hardening, SVG/DOM sanitizers, and UI fail-closed invariants."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from apps.autopilot.binder_templates import package_auditor_zip, remove_stale_deliverables
from apps.autopilot.draft_updates import build_binder_manifest, draft_autofixes

NODE = shutil.which("node") or "/opt/homebrew/bin/node"
STATIC = ROOT / "apps" / "command_center" / "static"


class TestAutopilotRedTeamHardening(unittest.TestCase):
    def test_autopilot_loc_caps_and_four_drafts(self) -> None:
        org_lines = len((ROOT / "apps/autopilot/binder_organizer.py").read_text(encoding="utf-8").splitlines())
        tpl_lines = len((ROOT / "apps/autopilot/binder_templates.py").read_text(encoding="utf-8").splitlines())
        self.assertLessEqual(org_lines, 380)
        self.assertLessEqual(tpl_lines, 350)
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            fixes_dir, applied_dir = ws / "fixes", ws / "applied"
            fixes = draft_autofixes(
                ws, fixes_dir, applied_dir,
                {"detected_ai_sdks": [], "detected_vector_dbs": [], "source_file_count": 1},
                regions=["eu", "us"], auto_stage_fixes=True,
                pub={"blocking_reasons": ["GATE_3_SECRET_EXPOSURE"], "remediations": ["Rotate key"]},
            )
            self.assertEqual(len(fixes), 4)

    def test_build_binder_manifest_fails_closed_on_truthy_non_bool_allowed(self) -> None:
        common = dict(
            cache_key="abc", inventory={}, evidence={}, total=0, percent=None, now_iso="2026-12-23T00:00:00Z",
            elapsed_ms=1.0, worker_threads=2, recon={}, regions=["us"], scope={"mode": "all_files", "selected_folders": []},
            limited=False, auto_stage_fixes=False, binder_items=[], excluded=[], fixes=[],
        )
        m1 = build_binder_manifest(pub={"allowed": "false", "blocking_reasons": []}, **common)
        m2 = build_binder_manifest(pub={"allowed": True, "blocking_reasons": "bad_type"}, **common)
        self.assertFalse(m1["publish_readiness_summary"]["allowed"])
        self.assertFalse(m2["publish_readiness_summary"]["allowed"])

    def test_symlinked_binder_dir_rejected_by_cleanup_and_packaging(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real_dir = Path(tmp) / "real"
            real_dir.mkdir()
            link_dir = Path(tmp) / "link_binder"
            link_dir.symlink_to(real_dir)
            with self.assertRaises(PermissionError):
                remove_stale_deliverables(link_dir, ["x.json"])
            with self.assertRaises(PermissionError):
                package_auditor_zip(link_dir, Path(tmp) / "fixes", {"binder_deliverables": [], "staged_fixes": []})


@unittest.skipUnless(Path(NODE).exists(), "node required")
class TestUiSanitizerAndGuardContracts(unittest.TestCase):
    def test_sensor_sdk_svg_sanitizer_blocks_nested_svg_parsererror_and_animation(self) -> None:
        sdk_js = (STATIC / "sensor_sdk.js").read_text(encoding="utf-8")
        harness = r"""
const vm = require('vm');
function makeNode(tag, ns) {
  return {
    nodeType: 1, nodeName: tag, localName: tag, namespaceURI: ns || 'http://www.w3.org/1999/xhtml',
    attributes: [], childNodes: [],
    setAttribute(k, v) { this.attributes.push({ name: k, value: String(v) }); },
    appendChild(c) { this.childNodes.push(c); },
    querySelectorAll() { return []; },
  };
}
const document = {
  readyState: 'complete',
  querySelector(s) { return s === 'svg' ? { namespaceURI: 'http://www.w3.org/2000/svg' } : null; },
  getElementById() { return null; },
  createElementNS(ns, tag) { return makeNode(tag, ns); },
  addEventListener() {},
};
class DOMParser {
  parseFromString(str) {
    if (str.includes('BAD_PARSE')) {
      return { querySelector: (q) => q === 'parsererror' ? makeNode('parsererror') : null, documentElement: makeNode('svg') };
    }
    const root = makeNode('svg');
    root.attributes = [{ name: 'viewBox', value: '0 0 10 10' }, { name: 'style', value: 'background:url(x)' }];
    const anim = makeNode('animateTransform');
    const nested = makeNode('svg');
    const okRect = makeNode('rect');
    okRect.attributes = [{ name: 'x', value: '1' }, { name: 'y', value: '1' }, { name: 'width', value: '2' }, { name: 'height', value: '2' }, { name: 'fill', value: '#0f172a' }];
    let deep = makeNode('g'), leaf = deep;
    for (let i = 0; i < 20; i++) { const n = makeNode('g'); leaf.childNodes.push(n); leaf = n; }
    root.childNodes.push(anim, nested, okRect, deep);
    return { querySelector: () => null, documentElement: root };
  }
}
const window = { location: { origin: 'http://127.0.0.1' }, addEventListener() {}, document };
const ctx = vm.createContext({ window, document, DOMParser, setInterval, clearInterval });
vm.runInContext(process.argv[1], ctx);
const sdk = window.CompliAheadSensorSDK;
const bad = sdk.sanitizeQrSvg('<svg>BAD_PARSE</svg>');
const clean = sdk.sanitizeQrSvg('<svg/>');
const childTags = clean.childNodes.map(c => c.nodeName);
let depth = 0, cur = clean.childNodes.find(c => c.nodeName === 'g');
while (cur && cur.childNodes.length) { depth++; cur = cur.childNodes[0]; }
console.log(JSON.stringify({
  badNull: bad === null,
  ns: clean.namespaceURI,
  attrs: clean.attributes.map(a => a.name),
  childTags,
  maxDepth: depth,
}));
"""
        proc = subprocess.run([NODE, "-e", harness, sdk_js], capture_output=True, text=True, timeout=30, check=True)
        out = json.loads(proc.stdout)
        self.assertTrue(out["badNull"])
        self.assertEqual(out["ns"], "http://www.w3.org/2000/svg")
        self.assertEqual(out["attrs"], ["viewBox"])
        self.assertEqual(out["childTags"], ["rect", "g"])
        self.assertLessEqual(out["maxDepth"], 16)

    def test_pairing_url_auditor_and_os_layer_contracts(self) -> None:
        os_js = (STATIC / "os_layer.js").read_text(encoding="utf-8")
        aud_js = (STATIC / "auditor.js").read_text(encoding="utf-8")
        onb_js = (STATIC / "onboarding.js").read_text(encoding="utf-8")
        self.assertIn("parsed.querySelector('parsererror')", os_js)
        self.assertIn("if (live.mintState === 'refused') return null;", os_js)
        self.assertIn("'SECTIONS_PRESENT'", os_js)
        self.assertIn("sectionLabels.get(clause?.status)", os_js)
        self.assertIn("project_review_draft", aud_js)
        self.assertIn("NO_EMBEDDED_SNAPSHOT", aud_js)
        self.assertIn("EMPTY_LEDGER", aud_js)
        self.assertIn("sigTampered", aud_js)
        self.assertIn("function updateFirstScanDisabled()", onb_js)
        self.assertNotIn("[data-watch-scope]", onb_js)


if __name__ == "__main__":
    unittest.main()
