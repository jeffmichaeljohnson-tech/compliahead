"""Round-trip synthetic Studio reports through the local and offline verifiers."""
from io import BytesIO
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.autopilot.binder_organizer import AutopilotOrganizer
from apps.autopilot.binder_verifier import verify_binder_zip
from apps.autopilot.project_evidence import compare_history, requirement_counts
from apps.command_center.server import CommandCenterStudio
from engine.integrity_ledger import PersistentWormLedgerFIM


class ProjectEvidence(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.app = CommandCenterStudio(self.root)
        self.site = self.root / "sample_folder"

    def sample(self):
        self.site.mkdir()
        (self.site / "project_marker.py").write_text("import openai\n")
        (self.site / "package.json").write_text(json.dumps({
            "name": "internal-sample-package", "license": "MIT", "dependencies": {"openai": "1.2.3"}}))
        (self.site / "example.png").write_bytes(b"synthetic media")

    def api(self, route, body=None, expected=200):
        headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                   "X-CompliAhead-CSRF": self.app.csrf_token}
        status, _, raw = self.app.dispatch_request("GET" if body is None else "POST",
            "/api/autopilot/" + route, headers, json.dumps(body).encode() if body is not None else b"")
        self.assertEqual(status, expected)
        return raw if raw.startswith(b"PK") else json.loads(raw)

    def scan(self, limited=False, region="global", again=None):
        scope = {"mode": "workspace_only" if limited else "all_files",
                 "selected_folders": [self.site.name] if limited else [], "regions": [region]}
        payload = {"expected_scope": again} if again else {"first_scope": scope, "cpu_mode": "balanced"}
        saved = self.api("scan-now", payload)["organizer"]
        self.raw = self.api("binder.zip")
        with ZipFile(BytesIO(self.raw)) as z:
            self.assertIsNone(z.testzip())
            self.members = {p: z.read(p) for p in z.namelist()}
        self.body = b" ".join(self.members.values())
        self.m = json.loads(self.members["MANIFEST_SHA256.json"])
        self.docs = {p.split("/")[1][:2]: json.loads(data) for p, data in self.members.items()
                     if p.startswith("audit_binder/")}
        self.assertEqual(self.m["scan_evidence"], saved["scan_evidence"])
        for report in self.docs.values():
            self.assertEqual(report["scan_evidence"], saved["scan_evidence"])
            self.assertTrue(report["next_step"])
            self.assertEqual(report["status"], "NOT_EVALUATED")
        self.verdict = verify_binder_zip(self.raw, self.root)
        self.assertTrue(self.verdict["digests_ok"] and self.verdict["clauses_ok"])
        self.assertFalse(self.verdict["conformity_claimed"])
        return saved

    def test_empty_has_no_assessment_or_score(self):
        self.scan()
        self.assertEqual(len(self.docs), 5)
        self.assertEqual(self.m["scan_evidence"]["control_count"], 0)
        self.assertEqual(self.docs["02"]["observations"]["manifest_count"], 0)
        self.assertEqual(self.docs["05"]["observations"]["mapped_framework_controls"], 0)
        self.assertIsNone(self.docs["03"]["publish_gate_readiness"]["readiness_score_pct"])
        self.assertEqual(self.docs["03"]["publish_gate_readiness"]["reason"], "EMPTY")
        for marker in (b"nomos-42-core", b"include-all", b"lawful_basis_art_6", b"conformity_note",
                       b"38 controls", b"72 subcategories"):
            self.assertNotIn(marker, self.body)
        self.assertFalse(self.verdict["integrity_ok"])

    def test_inventory_and_notice_observations_follow_rescan(self):
        self.sample()
        saved = self.scan()
        inventory = self.docs["02"]["observations"]
        self.assertEqual(inventory["manifest_types"], ["package.json"])
        self.assertIn("MIT", inventory["license_markers"])
        self.assertIn("openai", inventory["sdk_markers"])
        self.assertNotIn(b"internal-sample-package", self.body)
        self.assertIsNone(self.docs["03"]["publish_gate_readiness"]["readiness_score_pct"])
        def states():
            return {item["id"]: item["state"] for item in self.m["scan_evidence"]["project_checks"]}
        self.assertEqual(states(), {"privacy": "review", "terms": "review", "media": "review"})
        (self.site / "PRIVACY.md").write_text("Information we collect for our AI service.")
        (self.site / "TERMS.md").write_text("Terms of use for our AI feature.")
        self.scan(again=saved["scan_scope"])
        self.assertEqual(states(), {"privacy": "observed", "terms": "observed", "media": "review"})
        self.assertEqual(self.docs["01"]["observations"]["policy_documents"], 2)
        self.assertEqual(self.m["scan_evidence"]["verified_count"], 0)

    def test_studio_keeps_source_and_history_local(self):
        self.sample()
        (self.root / "index.html").write_text("<html><body>synthetic_page_marker</body></html>")
        (self.site / "PRIVACY.md").write_text("synthetic_notice_marker")
        (self.site / "package.json").write_text('{"license":"private_license_marker"}')
        PersistentWormLedgerFIM(self.root).create_checkpoint()
        saved = self.scan()
        self.assertTrue(saved["local_review_sources"])
        self.assertTrue(self.verdict["chain_binding_ok"])
        self.assertNotIn("WORM_CHAIN_SNAPSHOT.json", self.members)
        self.assertNotIn("auto_fixes/WCAG_ACCESSIBILITY_AUTOFIX.html", self.members)
        self.assertNotIn("policy_inventory", self.m)
        self.assertNotIn("cache_key", self.m)
        for marker in (str(self.root), "sample_folder", "project_marker.py", "PRIVACY.md",
                       "private_license_marker", "synthetic_page_marker", "synthetic_notice_marker"):
            self.assertNotIn(marker.encode(), self.body)

    def test_restricted_scan_omits_folder_names_and_outside_files(self):
        self.sample()
        (self.root / "outside.py").write_text("import anthropic")
        self.scan(limited=True)
        self.assertEqual(self.m["scan_scope"], {"mode": "workspace_only", "folder_count": 1})
        self.assertEqual(self.m["scan_evidence"]["files_seen"], 3)
        self.assertEqual(self.docs["03"]["publish_gate_readiness"]["reason"], "LIMITED_SCOPE")
        for marker in (b"sample_folder", b"outside.py", b"anthropic"):
            self.assertNotIn(marker, self.body.lower())
        self.assertFalse(self.verdict["chain_binding_ok"])

    def test_us_reports(self):
        self.scan(region="us")
        self.assertEqual(set(self.docs), {"02", "03", "05"})

    def test_eu_reports(self):
        self.scan(region="eu")
        self.assertEqual(set(self.docs), {"01", "02", "03", "04"})

    def test_prior_format_needs_new_scan(self):
        self.scan()
        org = AutopilotOrganizer.from_saved_state(self.root)
        data = json.loads(org.summary_path.read_bytes())
        del data["report_format"]
        org.summary_path.write_text(json.dumps(data))
        self.assertEqual(self.api("binder.zip", expected=409)["error"], "SCAN_REQUIRED")

    def test_empty_history_is_unknown_and_different_histories_still_fail(self):
        raw = AutopilotOrganizer(self.root).build_auditor_pack_zip_bytes()
        with ZipFile(BytesIO(raw)) as z:
            self.assertIn("WORM_CHAIN_SNAPSHOT.json", z.namelist())
        result = verify_binder_zip(raw, self.root)
        self.assertEqual(result["worm_chain"]["reason"], "EMPTY_LEDGER")
        self.assertFalse(result["integrity_ok"])
        local = {"status": "INTACT", "reason": "", "chain_hashes": ["a"]}
        other = {**local, "chain_hashes": ["b"]}
        self.assertEqual(compare_history(local, other)[0]["reason"], "SNAPSHOT_DIVERGES_FROM_LOCAL_LEDGER")

    def test_unchecked_requirements_do_not_count(self):
        self.assertEqual(requirement_counts({"total_count": 5, "verified_count": 0,
                                             "genesis": {"genesis_complete": False}}), (0, 0))
        self.assertEqual(requirement_counts({"total_count": 5, "verified_count": 2}), (5, 2))
        with self.assertRaises(ValueError):
            requirement_counts({"total_count": 1, "verified_count": 2})

    @unittest.skipUnless(shutil.which("node"), "Node required for offline verification")
    def test_offline_verifier_reports_draft_and_no_embedded_history(self):
        self.sample()
        self.scan()
        script = """const v = require(process.argv[1]);
        v.verifyBinderZip(new Uint8Array(require('fs').readFileSync(0)), {})
          .then(report => process.stdout.write(JSON.stringify(report)));"""
        raw = subprocess.check_output(["node", "-e", script,
            str(ROOT / "apps/command_center/static/offline_auditor_verifier.js")], input=self.raw, timeout=25)
        report = json.loads(raw)
        self.assertTrue(report["project_review_draft"] and report["digests_ok"])
        self.assertEqual(report["clauses"], self.verdict["clauses"])
        self.assertEqual(report["worm_chain"]["reason"], "NO_EMBEDDED_SNAPSHOT")
        self.assertFalse(report["integrity_ok"])
