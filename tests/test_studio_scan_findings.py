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
from bootstrap.repo_recon import POLICY_LIMIT, SYNTHETIC_MEDIA_EXTENSIONS, media_signals, scan_target_project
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

    def test_binary_and_undecodable_bytes_do_not_invent_text_or_imports(self):
        (self.root / "data.bin").write_bytes(b"\0\1\2")
        (self.root / "image.jpg").write_bytes(b"\xff\xd8\xff\xd9")
        self.write("readme.md", "A text file")
        result = scan_target_project(self.root)
        self.assertEqual((result["files_seen"], result["text_files_read"], result["unreadable_count"]), (3, 1, 0))
        (self.root / "app.py").write_bytes(b"import open\xffai\n")
        (self.root / "app.ts").write_bytes(b"import 'openai';\0")
        evidence = self.scan()["scan_evidence"]
        self.assertEqual(evidence["result"], "INCOMPLETE")
        self.assertEqual((evidence["text_files_read"], evidence["unreadable_count"]), (1, 2))
        self.assertEqual(evidence["project_checks"], [])

    def test_local_import_locations_for_lists_aliases_and_multiline_statements(self):
        for path, source, line in (
            ("app.py", "\ufeffimport openai", 1),
            ("app.py", "# example\nimport os, openai as sdk", 2),
            ("app.py", "if use_ai: import openai", 1),
            ("app.py", "from helper import x; import openai", 1),
            ("app.MJS", "// import example\nimport {\n OpenAI\n} from 'openai';", 2),
            ("app.ts", "const sdk = require('openai');", 1),
            ("app.js", "const t = '/*';\nimport 'openai';", 2),
        ):
            with self.subTest(source=source):
                self.write(path, source)
                rows, refs = project_review(scan_target_project(self.root), False)
                self.assertEqual(refs["privacy"], [f"{path}:{line}"])
                self.assertIn("OpenAI", rows[0]["evidence"])
                (self.root / path).unlink()

    def test_local_names_templates_and_comments_are_not_sdk_imports(self):
        self.write("app.py", "from local import foo, openai\nfrom .openai import x\nimport local as openai\nraise err from openai\n")
        self.write("example.ts", "const help = `\nimport SDK from 'openai';\n`;\n/*\nimport 'openai';\n*/")
        self.assertEqual(project_review(scan_target_project(self.root), False), ([], {}))

    def test_javascript_field_cues_stay_local_and_respect_selection(self):
        self.write("outside.py", "import anthropic")
        self.write("site/contact.ts", "// sample\nconst customerEmail: string = record.email;")
        saved = self.scan(selected=True)
        row, = saved["scan_evidence"]["project_checks"]
        self.assertEqual((row["id"], row["state"]), ("privacy", "unknown"))
        self.assertIn("cannot confirm data collection", row["evidence"])
        self.assertEqual(saved["local_review_sources"], {"privacy": ["site/contact.ts:2"]})
        archive = AutopilotOrganizer.from_saved_state(self.root).build_auditor_pack_zip_bytes()
        self.assertTrue(verify_binder_zip(archive, self.root)["clauses_ok"])
        with ZipFile(BytesIO(archive)) as z:
            export = b" ".join(z.read(n) for n in z.namelist())
            for local in (b"contact.ts", b"customerEmail", b"record.email", b"outside.py"):
                self.assertNotIn(local, export)
        self.write("site/contact.ts", "const unrelated = 1;")
        refreshed = self.scan(again=saved["scan_scope"])
        self.assertEqual(refreshed["scan_evidence"]["project_checks"], [])
        self.assertEqual(refreshed["local_review_sources"], {})

    def test_javascript_field_evidence_keeps_import_and_document_references(self):
        for path, statement in (
            ("site/form.js", "const customer_email = data.email;"),
            ("site/view.ts", "let patient_record: Record<string, unknown> = sample;"),
            ("site/input.jsx", "const { name, user_email: mail } = form;"),
            ("site/data.tsx", "export const applicantResume = sample;"),
        ):
            with self.subTest(path=path):
                self.write(path, "import sdk from 'openai';\n" + statement)
                self.write("PRIVACY.md", "Our AI feature processes account data.")
                rows, refs = project_review(scan_target_project(self.root), False)
                self.assertEqual(refs["privacy"], [path + ":1", path + ":2", "PRIVACY.md"])
                self.assertEqual(refs["terms"], [path + ":1"])
                notice = next(row for row in rows if row["id"] == "privacy")
                self.assertIn("OpenAI", notice["evidence"])
                self.assertIn("possible personal data field", notice["evidence"])
                (self.root / path).unlink()

    def test_javascript_examples_are_not_field_observations(self):
        self.write("demo.mjs", """// const customer_email = record.email;
/*
let patientRecord = sample;
*/
const message = `
const applicantResume = sample;
`;
const code = 'const customer_email = sample;';
const user_email_docs = help;
const authUser = require('sample');
import {personal_data} from './docs';
const clerk = sample;
""")
        self.assertEqual(project_review(scan_target_project(self.root), False), ([], {}))

    def test_unreadable_notice_and_skips_keep_unknowns(self):
        self.write("site/data.py", "customer_email = None")
        self.write("site/PRIVACY.md", "")
        self.write("site/large.py", "a" * (POLICY_LIMIT + 1))
        e = self.scan(selected=True)["scan_evidence"]
        self.assertEqual((e["result"], e["unreadable_count"], e["oversized_count"]), ("INCOMPLETE", 1, 1))
        self.assertEqual([(r["id"], r["state"]) for r in e["project_checks"]], [("privacy", "unknown")])

    def test_media_markers_must_be_contiguous_even_when_sampling_both_ends(self):
        path = self.root / "clip.mp4"
        scope = None
        for left, right, flags in ((b"iscc:abcde", b"fghij", (True, False)),
                                   (b"jumb urn:c2", b"pa:example", (True, False)),
                                   (b"trainedalgori", b"thmicmedia", (False, True))):
            for gap in (b"", b" "):
                with self.subTest(left=left, gap=gap):
                    path.write_bytes(left.rjust(65536) + gap + right.ljust(65536))
                    expected = (False, False) if gap else flags
                    self.assertEqual(media_signals(path, boundary=self.root), expected)
                    org = self.scan(again=scope)
                    scope = org["scan_scope"]
                    row, = org["scan_evidence"]["project_checks"]
                    self.assertEqual(row["state"], "observed" if expected[0] else "review")
        for part in (b"iscc:abcdefghij", b"jumb c2pa.claim"):
            for head, tail in ((part, b""), (b"", part)):
                path.write_bytes(head + b" " * 131073 + tail)
                self.assertEqual(media_signals(path, boundary=self.root), (True, False))

    def test_media_coverage_matches_displayed_formats(self):
        suffixes = {".mp4", ".mov", ".png", ".webp", ".wav", ".mp3"}
        self.assertEqual(set(SYNTHETIC_MEDIA_EXTENSIONS), suffixes)
        for suffix in suffixes | {".jpeg", ".gif", ".avif"}:
            (self.root / ("sample" + suffix.upper())).write_bytes(b"\0sample")
        evidence = self.scan()["scan_evidence"]
        self.assertEqual((evidence["files_seen"], evidence["media_count"]), (9, 6))
        self.assertIn("samples or sidecars", evidence["project_checks"][0]["evidence"])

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

    def test_declared_python_dependencies_are_local_cues_without_runtime_claims(self):
        for name, source, sdk, suffix in (
            ("requirements.txt", "# sample\nOpenAI[extra]>=1.0,<3  # review", "OpenAI", ":2"),
            ("requirements-model.txt", 'google_genai==1.2 ; python_version >= "3.11"', "Google Gen AI", ":1"),
            ("pyproject.toml", '[project]\ndependencies = [\n"anthropic~=1.2",\n]', "Anthropic", ""),
            ("pyproject.toml", '[tool.poetry.dependencies]\nlangchain = "^0.3"', "LangChain", ""),
        ):
            with self.subTest(name=name, sdk=sdk):
                self.write(name, source)
                rows, refs = project_review(scan_target_project(self.root), False)
                self.assertEqual([row["id"] for row in rows], ["privacy", "terms"])
                self.assertIn(sdk + " dependency", rows[0]["evidence"])
                self.assertIn("whether the package runs", rows[0]["evidence"])
                self.assertEqual(refs["privacy"], [name + suffix])
                (self.root / name).unlink()

    def test_dependency_examples_exclusions_and_source_priority(self):
        self.write("requirements-dev.txt", "# openai\n-r other.txt\n./anthropic\nopenai-extra==1\nopenai is optional")
        self.write("other.txt", "openai")
        self.write("pyproject.toml", '[project]\ndescription="openai"\n[project.optional-dependencies]\ntest=["replicate"]')
        self.assertEqual(project_review(scan_target_project(self.root), False), ([], {}))
        self.write("requirements.txt", "openai==2")
        self.write("site/main.py", "import anthropic")
        org = self.scan()
        self.assertEqual(org["local_review_sources"]["privacy"], ["site/main.py:1"])
        self.assertIn("Anthropic import", org["scan_evidence"]["project_checks"][0]["evidence"])

    def test_selected_dependencies_and_manifest_errors_survive_export_without_paths(self):
        self.write("requirements.txt", "openai")
        self.write("site/requirements-model.txt", "replicate==1.23.456")
        self.write("site/package.json", '{"name":"private-sample",')
        org = self.scan(selected=True)
        checks = org["scan_evidence"]["project_checks"]
        self.assertEqual([c["id"] for c in checks], ["manifest", "privacy", "terms"])
        self.assertTrue(all(c["state"] == "unknown" for c in checks))
        self.assertIn("Replicate dependency", checks[1]["evidence"])
        self.assertEqual(org["local_review_sources"]["manifest"], ["site/package.json"])
        self.assertEqual(org["local_review_sources"]["terms"], ["site/requirements-model.txt:1"])
        archive = AutopilotOrganizer.from_saved_state(self.root).build_auditor_pack_zip_bytes()
        with ZipFile(BytesIO(archive)) as z:
            export = b" ".join(z.read(n) for n in z.namelist())
            for private in (b"private-sample", b"1.23.456", b"site/", b"requirements-model.txt"):
                self.assertNotIn(private, export)
        self.assertTrue(verify_binder_zip(archive, self.root)["clauses_ok"])
        self.write("site/package.json", '{"private":true}')
        self.write("site/requirements-model.txt", "# removed")
        refreshed = self.scan(again=org["scan_scope"])
        self.assertEqual(refreshed["scan_evidence"]["project_checks"], [])

    def test_invalid_dependency_structures_are_unconfirmed(self):
        for name, source in (("pyproject.toml", "[project"), ("pyproject.toml", '[project]\ndependencies="openai"'),
                             ("package.json", '[]'), ("package.json", '{"dependencies":"openai"}')):
            with self.subTest(name=name, source=source):
                self.write(name, source)
                rows, refs = project_review(scan_target_project(self.root), False)
                self.assertEqual([(row["id"], row["state"]) for row in rows], [("manifest", "unknown")])
                self.assertEqual(refs["manifest"], [name])
                (self.root / name).unlink()

    def test_possible_credentials_are_grouped_and_only_examples_shown_locally(self):
        signals = [{"path": f"src/file{i}.py", "kind": "example"} for i in range(10)]
        rows, refs = project_review({"secret_exposures": signals + signals}, True)
        self.assertEqual(len(refs["credentials"]), 3)
        self.assertIn("10", rows[0]["evidence"])
        self.assertNotIn("src/", json.dumps(rows))
