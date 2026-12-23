"""Regression coverage for evidence shown after the first local scan."""
from io import BytesIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from apps.autopilot.binder_organizer import (AutopilotOrganizer, deregister_background_worker,
                                               get_or_create_background_worker)
from apps.autopilot.binder_verifier import verify_binder_zip
from apps.autopilot.workspace_scope import scan_evidence
from apps.command_center.server import CommandCenterStudio
from bootstrap.repo_recon import POLICY_LIMIT, scan_target_project
from bootstrap.scan_findings import project_review


class StudioChecks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.studio = CommandCenterStudio(self.root)

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def scan(self, *, selected=False, again=None):
        scope = {"mode": "workspace_only" if selected else "all_files",
                 "selected_folders": ["site"] if selected else [], "regions": ["us"]}
        payload = {"expected_scope": again} if again else {"first_scope": scope, "cpu_mode": "balanced"}
        headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                   "X-CompliAhead-CSRF": self.studio.csrf_token}
        status, _, raw = self.studio.dispatch_request("POST", "/api/autopilot/scan-now", headers,
                                                     json.dumps(payload).encode())
        self.assertEqual(status, 200, raw[:100])
        result = json.loads(raw)["organizer"]
        cached = AutopilotOrganizer.from_saved_state(self.root).cached_summary()
        self.assertEqual(cached["scan_evidence"], result["scan_evidence"])
        self.assertEqual(cached["local_review_sources"], result["local_review_sources"])
        return result

    def test_monitor_error_preserves_saved_scan_and_manual_recovery(self):
        self.write("site/app.py", "import openai")
        org = self.scan(selected=True)
        worker = get_or_create_background_worker(self.root, cpu_mode="balanced", auto_start=False)
        self.addCleanup(deregister_background_worker, self.root)
        with patch("apps.autopilot.binder_organizer.monitor_tick", side_effect=OSError("unavailable")):
            worker.run_cycle()

        def read(route):
            code, _, raw = self.studio.dispatch_request("GET", "/api/autopilot/" + route,
                                                        {"Host": "localhost:8430"}, b"")
            self.assertEqual(code, 200)
            return json.loads(raw)

        self.write("site/PRIVACY.md", "Data processing for our AI service.")
        for expected in ("unknown", "observed"):
            if expected == "observed":
                org = self.scan(again=org["scan_scope"])
            with patch.object(AutopilotOrganizer, "_scan", side_effect=AssertionError("Unexpected scan")):
                status = read("status")
                self.assertEqual(status["worker"]["last_error"], "OSError")
                self.assertEqual(status["organizer"]["status"], "PARTIAL")
                self.assertEqual(status["organizer"], read("binder")["organizer"])
                evidence = status["organizer"]["scan_evidence"]
                self.assertEqual(evidence, org["scan_evidence"])
                states = {row["id"]: row["state"] for row in evidence["project_checks"]}
                self.assertEqual(states, {"privacy": expected, "terms": "unknown"})

    def test_first_scan_review_evidence_survives_export_without_local_locations(self):
        self.write("site/app.py", "# example\nimport openai\n")
        self.write("site/PRIVACY.md", "Privacy information for our example service.")
        self.write("site/sample.png", "sample")
        self.write("outside.py", "value = 1")
        org = self.scan()
        e = org["scan_evidence"]
        self.assertEqual(e["result"], "PROJECT_CHECKS")
        self.assertEqual((e["control_count"], e["verified_count"]), (0, 0))
        self.assertIsNone(org["completion_percent"])
        self.assertEqual([r["id"] for r in e["project_checks"]], ["privacy", "terms", "media"])
        self.assertTrue(all(r["action"] and r["state"] == "review" for r in e["project_checks"]))
        self.assertIn("AI reference", e["project_checks"][0]["evidence"])
        self.assertEqual(org["local_review_sources"]["privacy"], ["site/app.py:2", "site/PRIVACY.md"])
        archive = AutopilotOrganizer.from_saved_state(self.root).build_auditor_pack_zip_bytes()
        with ZipFile(BytesIO(archive)) as z:
            manifest = json.loads(z.read("MANIFEST_SHA256.json"))
            soa = json.loads(z.read("audit_binder/03_ISO_42001_SOA_AND_READINESS.json"))
            self.assertEqual(manifest["scan_evidence"], e)
            self.assertEqual(soa["scan_evidence"], e)
            self.assertNotIn("local_review_sources", manifest)
            self.assertNotIn("site/app.py", json.dumps(e))
            self.assertNotIn("site/app.py:2", json.dumps(soa))
        self.assertTrue(verify_binder_zip(archive, self.root)["digests_ok"])

    def test_selected_folders_do_not_infer_missing_project_documents(self):
        self.write("site/client.ts", "import SDK from '@anthropic-ai/sdk';")
        self.write("PRIVACY.md", "Privacy for the Anthropic AI feature and data processing.")
        self.write("outside.png", "sample")
        org = self.scan(selected=True)
        e = org["scan_evidence"]
        self.assertEqual((e["result"], e["files_seen"]), ("SELECTED_FOLDERS", 1))
        self.assertEqual([r["state"] for r in e["project_checks"]], ["unknown", "unknown"])
        self.assertTrue(all("selected folders" in r["evidence"] for r in e["project_checks"]))
        self.assertEqual(org["local_review_sources"]["privacy"], ["site/client.ts:1"])

    def test_rescan_replaces_observations_without_changing_formal_totals(self):
        self.write("app.py", "from openai import OpenAI")
        org = self.scan()
        self.assertEqual(len(org["scan_evidence"]["project_checks"]), 2)
        self.write("PRIVACY.md", "Privacy and data processing for AI services.")
        self.write("terms.md", "Use of generative AI features and limitations.")
        updated = self.scan(again=org["scan_scope"])
        e = updated["scan_evidence"]
        self.assertEqual([r["state"] for r in e["project_checks"]], ["observed", "observed"])
        self.assertIsNone(updated["completion_percent"])
        formal = scan_evidence(scan_target_project(self.root), False, 5, 2, e["project_checks"])
        self.assertEqual((formal["result"], formal["control_count"], formal["verified_count"]),
                         ("CONTROLS_CHECKED", 5, 2))

    def test_documentation_examples_and_private_packages_do_not_trigger_review(self):
        self.write("sample.py", '"""\nimport openai\n"""\n# import anthropic\n')
        self.write("notes.md", "import openai")
        self.write("package.json", '{"name":"local","private":true}')
        self.write("unused.js", "/*\nimport SDK from 'openai';\n*/")
        self.write("node_modules/lib/app.py", "import openai")
        e = self.scan()["scan_evidence"]
        self.assertEqual(e["project_checks"], [])
        self.assertEqual(e["result"], "INVENTORY_ONLY")

    def test_unreadable_notice_and_skips_keep_unknowns(self):
        self.write("site/data.py", "customer_email = None")
        self.write("site/PRIVACY.md", "")
        self.write("site/large.py", "a" * (POLICY_LIMIT + 1))
        e = self.scan(selected=True)["scan_evidence"]
        self.assertEqual((e["result"], e["unreadable_count"], e["oversized_count"]), ("INCOMPLETE", 1, 1))
        self.assertEqual([(r["id"], r["state"]) for r in e["project_checks"]], [("privacy", "unknown")])

    def test_marker_is_not_a_rights_decision_and_media_errors_are_separate(self):
        self.write("site/one.png", "sample")
        self.write("site/one.png.c2pa.json", '{"claim_generator":"example"}')
        self.write("site/two.png", "sample")
        self.write("site/two.png.c2pa.json", "{")
        e = self.scan(selected=True)["scan_evidence"]
        self.assertEqual(e["result"], "INCOMPLETE")
        row, = e["project_checks"]
        self.assertEqual(row["state"], "unknown")
        self.assertIn("1 of 2", row["evidence"])
        self.assertIn("No marker detected in 0", row["evidence"])
        self.assertIn("Incomplete samples: 1", row["evidence"])

    def test_notice_for_another_provider_and_hidden_text_do_not_count(self):
        self.write("app.py", "import anthropic")
        self.write("policies/platforms/sample/privacy.md", "Data processing and AI privacy disclosure.")
        self.write("terms.html", "<script>Generative AI</script><p>Terms for an example website</p>")
        rows, refs = project_review(scan_target_project(self.root), False)
        self.assertEqual([r["state"] for r in rows], ["review", "review"])
        self.assertNotIn("platforms", json.dumps(refs))
        self.assertIn("AI reference", rows[1]["evidence"])

    def test_dependency_and_license_cues_do_not_echo_project_values(self):
        self.write("package.json", '{"name":"sample-app","dependencies":{"openai":"example-version"}}')
        rows, refs = project_review(scan_target_project(self.root), False)
        self.assertEqual([r["id"] for r in rows], ["privacy", "terms", "package"])
        self.assertIn("OpenAI dependency", rows[0]["evidence"])
        self.assertEqual(refs["package"], ["package.json"])
        self.assertNotIn("example-version", json.dumps(rows))

    def test_possible_credentials_are_grouped_and_only_examples_shown_locally(self):
        signals = [{"path": f"src/file{i}.py", "kind": "example"} for i in range(10)]
        rows, refs = project_review({"secret_exposures": signals + signals}, True)
        self.assertEqual(len(refs["credentials"]), 3)
        self.assertIn("10", rows[0]["evidence"])
        self.assertNotIn("src/", json.dumps(rows))
