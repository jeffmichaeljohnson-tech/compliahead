"""Round-trip synthetic Studio reports through the local and offline verifiers."""
import base64
import hashlib
from io import BytesIO
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
LINUX_CHROME_FLAGS = ["--no-sandbox", "--disable-dev-shm-usage"] if sys.platform.startswith("linux") else []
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
        self.assertEqual(self.verdict["reported_scan"]["files_seen"], self.m["scan_evidence"]["files_seen"])
        self.assertTrue(self.verdict["draft_inventory_ok"])
        coverage = self.verdict["reported_scan"]
        self.assertEqual(coverage["regions"], self.m["regions"])
        self.assertEqual(coverage["scanned_at"], self.m["last_organized_iso"])
        self.assertEqual(coverage["scope"], self.m["scan_scope"]["mode"])
        self.assertEqual(coverage["folder_count"], self.m["scan_scope"]["folder_count"])
        self.assertEqual(coverage["result"], self.m["scan_evidence"]["result"])
        self.assertFalse(self.verdict["conformity_claimed"])
        return saved

    def test_report_writes_crossing_midnight_keep_one_scan_timestamp(self):
        import time
        from apps.autopilot import binder_organizer

        self.sample()
        reports = binder_organizer.project_reports
        start = 1735689599  # 2024-12-31 23:59:59 UTC
        with patch.object(binder_organizer, "time", wraps=time) as clock:
            clock.time.return_value = start
            clock.gmtime.side_effect = lambda seconds=None: time.gmtime(start if seconds is None else seconds)

            def cross_midnight(*args):
                clock.time.return_value = start + 1
                return reports(*args)

            with patch.object(binder_organizer, "project_reports", side_effect=cross_midnight):
                saved = self.scan(limited=True)
        for record in (saved, self.m):
            self.assertEqual(record["last_organized_iso"], "2024-12-31T23:59:59Z")
            self.assertEqual(record["last_organized_epoch"], start)
        self.assertTrue(all(doc["generated_at"] == saved["last_organized_iso"] for doc in self.docs.values()))

    def test_local_verification_returns_one_opt_in_snapshot_across_rescans(self):
        def verify(**body):
            headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                       "X-CompliAhead-CSRF": self.app.csrf_token}
            status, _, raw = self.app.dispatch_request(
                "POST", "/api/auditor/verify-binder", headers, json.dumps(body).encode())
            self.assertEqual(status, 200)
            return json.loads(raw)

        self.sample()
        saved = self.scan()
        self.assertNotIn("local_zip_b64", verify(use_local_binder=True))
        first = verify(use_local_binder=True, include_local_zip=True)
        (self.site / "PRIVACY.md").write_text("Sample notice")
        self.scan(again=saved["scan_scope"])
        second = verify(use_local_binder=True, include_local_zip=True)
        for result, count in ((first, 3), (second, 4)):
            raw = base64.b64decode(result["local_zip_b64"], validate=True)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), result["zip_sha256"])
            self.assertEqual(result["reported_scan"]["files_seen"], count)
            self.assertEqual(verify_binder_zip(raw, self.root)["reported_scan"], result["reported_scan"])
        uploaded = verify(binder_zip_b64=first["local_zip_b64"], include_local_zip=True)
        self.assertNotIn("local_zip_b64", uploaded)
        self.assertEqual(uploaded["zip_sha256"], first["zip_sha256"])

    def test_offline_picker_drop_and_expected_key_invalidate_old_results(self):
        mac = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        browser = str(mac) if mac.is_file() else shutil.which("chromium") or shutil.which("google-chrome")
        if not browser:
            self.skipTest("Chromium or Chrome required")
        self.sample()
        saved = self.scan(limited=True)
        first = base64.b64encode(self.raw).decode()
        (self.site / "extra.py").write_text("item = 1")
        self.scan(again=saved["scan_scope"])
        second = base64.b64encode(self.raw).decode()
        static = ROOT / "apps/command_center/static"
        base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        for name in ("offline_auditor_verifier.js", "offline_auditor_verifier.css"):
            (base / name).write_bytes((static / name).read_bytes())
        html = (static / "CompliAhead_Stage2_Offline_Auditor_Verifier.html").read_text(encoding="utf-8")
        page = base / "audit.html"
        page.write_text(html.replace("</body>", '<script src="exercise.js"></script></body>'), encoding="utf-8")
        exercise = """window.addEventListener('load', async () => {
  const id = key => document.getElementById('oav-'+key), input = id('file'), key = id('key-id');
  // Chrome can advance virtual timers before file reads and verification finish.
  const tick = () => new Promise(resolve => {
    const channel = new MessageChannel();
    channel.port1.onmessage = () => { channel.port1.close(); channel.port2.close(); resolve(); };
    channel.port2.postMessage(0);
  });
  const check = (ok, msg) => { if (!ok) throw Error(msg); };
  const zip = (raw,name) => new File([Uint8Array.from(atob(raw), x=>x.charCodeAt(0))],name,{type:'application/zip'});
  const a = zip('FIRST_ARCHIVE','one.zip'), b = zip('SECOND_ARCHIVE','two.zip');
  const files = (...items) => {const d=new DataTransfer(); items.forEach(f=>d.items.add(f)); return d;};
  const pick = f => { input.files=files(f).files; input.dispatchEvent(new Event('change')); };
  const drop = (...items) => id('drop').dispatchEvent(new DragEvent('drop',{dataTransfer:files(...items),cancelable:true}));
  const clear = () => !id('files').firstChild && !id('origin').textContent && !id('coverage').textContent &&
    !id('output').textContent.includes('zip_sha256') && !id('integrity').classList.contains('oav-badge-ok');
  async function expect(n) {
    while (id('output').textContent.startsWith('Verifying')) await tick();
    check(id('output').textContent.startsWith('{'),'missing completed result');
    check(JSON.parse(id('output').textContent).reported_scan.files_seen===n,'wrong archive');
    const text=id('coverage').textContent;
    check(text.includes('Supported media files 1') && text.includes('MP4, MOV, PNG, WebP, WAV and MP3') &&
      text.includes('first and last 64 KiB'),'media sample limits');
    check(text.includes('Selected folders (1)') && text.includes(' UTC') && text.includes('Markets Global') && text.includes('Files seen '+n),'coverage');
  }
  try {
    pick(a); id('verify').click(); await expect(3);
    pick(b); check(clear(),'changed selection');
    pick(a); drop(b); await expect(4);
    check(input.files[0].name==='two.zip','stale filename');
    id('verify').click(); await expect(4);
    key.value='sample'; key.dispatchEvent(new Event('input')); check(clear(),'changed expected key');
    key.value=''; key.dispatchEvent(new Event('input'));
    drop(a,b); check(clear() && !input.files.length,'ambiguous drop');
    let finish;
    const bytes=await a.arrayBuffer();
    a.arrayBuffer=()=>new Promise(done=>{finish=done;});
    pick(a); id('verify').click(); pick(b); finish(bytes); await tick(); await tick();
    check(clear(),'late result');
    document.body.dataset.review='pass';
  } catch(e) { document.body.dataset.review=e.message; }
});"""
        (base / "exercise.js").write_text(exercise.replace("FIRST_ARCHIVE", first).replace("SECOND_ARCHIVE", second), encoding="utf-8")
        result = subprocess.run([
            browser, "--headless=new", *LINUX_CHROME_FLAGS, "--disable-background-networking", "--disable-extensions", "--no-first-run",
            "--disable-sync", "--no-default-browser-check", "--user-data-dir=" + str(base / "profile"),
            "--virtual-time-budget=11000", "--dump-dom", page.as_uri(),
        ], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=55)
        self.assertEqual(result.returncode, 0)
        marker = re.search(r'<body[^>]* data-review="([^"]+)"', result.stdout)
        self.assertIsNotNone(marker, "Fixture did not finish")
        self.assertEqual(marker[1], "pass")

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

    def test_sdk_markers_match_direct_evidence_in_all_drafts_and_after_rescan(self):
        self.sample()
        (self.site / "project_marker.py").write_text("# import openai\nfrom google import genai\nimport langgraph")
        (self.site / "example.ts").write_text("import 'replicate';\nimport '@anthropic-ai/sdk';\n// import 'openai';")
        (self.site / "package.json").write_text('{"private":true,"dependencies":{"@langchain/core":"1","@vapi-ai/web":"2"}}')
        (self.site / "requirements.txt").write_text("google_genai>=1\ntransformers\n# elevenlabs")
        (self.site / "notes.md").write_text("openai and elevenlabs")
        saved = self.scan(limited=True)
        expected = ["anthropic", "google-genai", "langchain", "langgraph", "replicate", "transformers", "vapi"]
        self.assertEqual(saved["detected_stack"]["ai_sdks"], expected)
        for key in ("01", "02", "04"):
            self.assertEqual(self.docs[key]["observations"]["sdk_markers"], expected)
        self.assertNotIn(b"example.ts", self.body)
        (self.site / "project_marker.py").write_text("from google import local as genai\nfrom .google import genai")
        (self.site / "example.ts").write_text("const message = 'import openai';")
        (self.site / "package.json").write_text('{"private":true,"description":"anthropic"}')
        (self.site / "requirements.txt").write_text("# transformers")
        current = self.scan(again=saved["scan_scope"])
        self.assertEqual(current["detected_stack"]["ai_sdks"], [])
        self.assertEqual([r["id"] for r in current["scan_evidence"]["project_checks"]], ["media"])
        for key in ("01", "02", "04"):
            self.assertEqual(self.docs[key]["observations"]["sdk_markers"], [])

    def test_inventory_counts_the_field_groups_observed_by_the_scan(self):
        scope = None
        for source, expected in (("// const user_email = sample;", 0),
                                 ("const customerEmail = sample;", 1),
                                 ("const {user_email, customerEmail, patientRecord} = form;", 2),
                                 ("const user_email = sample;\nlet customerEmail = sample;", 1),
                                 ("let unrelated = sample;", 0)):
            with self.subTest(source=source):
                (self.root / "form.ts").write_text(source)
                scope = self.scan(again=scope)["scan_scope"]
                observed = self.docs["01"]["observations"]["data_field_pattern_count"]
                self.assertEqual(observed, expected)
                self.assertEqual([r["id"] for r in self.m["scan_evidence"]["project_checks"]],
                                 ["privacy"] if expected else [])
                self.assertNotIn(b"customerEmail", self.body)
                self.assertNotIn(b"patientRecord", self.body)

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

    def test_saved_reports_match_the_scan_before_display_or_packaging(self):
        from apps.autopilot import binder_templates
        from apps.autopilot.workspace_scope import ScanUnavailable

        self.sample()
        self.scan()
        org = AutopilotOrganizer.from_saved_state(self.root)
        original = org.summary_path.read_bytes()
        with patch.object(AutopilotOrganizer, "_scan", side_effect=AssertionError("unexpected scan")), \
                patch.object(binder_templates, "build_manifest_signature") as sign:
            for case in ("count", "total", "duplicate", "markets", "size", "read", "label", "omitted",
                         "findings", "missing", "malformed"):
                with self.subTest(case=case):
                    saved = json.loads(original)
                    rows = saved["binder_deliverables"]
                    evidence = saved["scan_evidence"]
                    if case == "count":
                        evidence["media_count"] = 900
                    elif case == "total":
                        saved["total_count"] = 100
                    elif case == "duplicate":
                        rows.append(rows[0])
                    elif case == "markets":
                        saved["regions"] = ["us"]
                    elif case == "size":
                        rows[0]["bytes"] += 1
                    elif case == "read":
                        evidence["text_files_read"] -= 1
                    elif case == "label":
                        rows[0]["status"] = "PARTIAL"
                    elif case == "omitted":
                        rows.pop()
                    elif case == "findings":
                        evidence["project_checks"].pop()
                    elif case == "missing":
                        del evidence["media_count"]
                    else:
                        rows[0] = None
                    org.summary_path.write_text(json.dumps(saved), encoding="utf-8")
                    status = self.api("status")["organizer"]
                    self.assertEqual(status["status"], "SCAN_ERROR")
                    self.assertEqual(status["binder_deliverables"], [])
                    self.assertNotIn("scan_evidence", status)
                    self.assertEqual(self.api("binder.zip", expected=409)["error"], "BINDER_CHANGED")
                    with self.assertRaisesRegex(ScanUnavailable, "BINDER_CHANGED"):
                        binder_templates.package_auditor_zip(org.binder_dir, org.fixes_dir, saved,
                                                             authority_signer=object())
                    sign.assert_not_called()
            org.summary_path.write_bytes(original)
            self.assertEqual(self.api("status")["organizer"]["status"], "SCAN_COMPLETE")
            self.assertTrue(verify_binder_zip(self.api("binder.zip"), self.root)["clauses_ok"])

    def test_nonfinite_report_is_rejected_before_export_even_with_matching_digest(self):
        self.scan()
        org = AutopilotOrganizer.from_saved_state(self.root)
        saved = json.loads(org.summary_path.read_bytes())
        row = saved["binder_deliverables"][0]
        path = org.binder_dir / row["filename"]
        doc = json.loads(path.read_bytes())
        doc["extra"] = float("nan")
        raw = json.dumps(doc).encode()
        path.write_bytes(raw)
        row.update(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        org.summary_path.write_text(json.dumps(saved), encoding="utf-8")
        self.assertEqual(self.api("status")["organizer"]["status"], "SCAN_ERROR")
        self.assertEqual(self.api("binder.zip", expected=409)["error"], "BINDER_CHANGED")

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

    def offline(self, archive):
        script = """const v = require(process.argv[1]);
        v.verifyBinderZip(new Uint8Array(require('fs').readFileSync(0)), {})
          .then(report => process.stdout.write(JSON.stringify(report)));"""
        raw = subprocess.check_output(["node", "-e", script,
            str(ROOT / "apps/command_center/static/offline_auditor_verifier.js")], input=archive, timeout=25)
        return json.loads(raw)

    @unittest.skipUnless(shutil.which("node"), "Node required for offline verification")
    def test_report_list_matches_markets_scope_and_actual_files(self):
        self.sample()
        PersistentWormLedgerFIM(self.root).create_checkpoint()
        self.scan()
        for case in ("markets", "duplicate", "extra", "size", "status", "unnamed", "reordered"):
            with self.subTest(case=case):
                m = json.loads(self.members["MANIFEST_SHA256.json"])
                rows = m["binder_deliverables"]
                if case == "markets":
                    m["regions"] = ["us"]
                elif case == "duplicate":
                    m["regions"] = ["global", "global"]
                elif case == "extra":
                    m["excluded_deliverables"] = ["other.json"]
                elif case == "size":
                    rows[0]["bytes"] += 1
                elif case == "status":
                    rows[0]["status"] = "PARTIAL"
                elif case == "unnamed":
                    rows.append({})
                else:
                    rows.reverse()
                data = BytesIO()
                with ZipFile(data, "w") as archive:
                    for name, content in self.members.items():
                        archive.writestr(name, json.dumps(m).encode() if name == "MANIFEST_SHA256.json" else content)
                local = verify_binder_zip(data.getvalue(), self.root)
                offline = self.offline(data.getvalue())
                valid = case == "reordered"
                self.assertEqual(local["integrity_ok"], valid)
                for report in (local, offline):
                    self.assertTrue(report["digests_ok"])
                    self.assertEqual(report["draft_inventory_ok"], valid)
                    self.assertEqual(report["clauses_ok"], valid)
                    self.assertEqual("reported_scan" in report, valid)
                self.assertEqual(local.get("reported_scan"), offline.get("reported_scan"))

    @unittest.skipUnless(shutil.which("node"), "Node required for offline verification")
    def test_draft_scan_agreement_and_required_reports(self):
        self.sample()
        PersistentWormLedgerFIM(self.root).create_checkpoint()
        self.scan()
        self.assertTrue(self.verdict["integrity_ok"])
        for change in ("count", "scope", "time", "epoch", "missing_epoch", "fractional_epoch", "boolean_epoch",
                       "checks", "exclude_software", "exclude_regional"):
            with self.subTest(change=change):
                entries = self.members.copy()
                manifest = json.loads(entries["MANIFEST_SHA256.json"])
                if change == "count":
                    manifest["scan_evidence"]["files_seen"] = 900
                elif change == "scope":
                    manifest["scan_scope"]["folder_count"] = 1
                elif change == "time":
                    manifest["last_organized_iso"] = "2000-01-01T00:00:00Z"
                elif change == "epoch":
                    manifest["last_organized_epoch"] += 86400
                elif change == "missing_epoch":
                    del manifest["last_organized_epoch"]
                elif change == "fractional_epoch":
                    manifest["last_organized_epoch"] += 0.5
                elif change == "boolean_epoch":
                    manifest["last_organized_epoch"] = True
                elif change == "checks":
                    manifest["scan_evidence"]["project_checks"] = []
                else:
                    prefix = "02_" if change == "exclude_software" else "04_"
                    items = manifest["binder_deliverables"]
                    item = next(row for row in items if row["filename"].startswith(prefix))
                    items.remove(item)
                    manifest["excluded_deliverables"].append(item["filename"])
                    del entries["audit_binder/" + item["filename"]]
                entries["MANIFEST_SHA256.json"] = json.dumps(manifest).encode()
                data = BytesIO()
                with ZipFile(data, "w") as archive:
                    for name, content in entries.items():
                        archive.writestr(name, content)
                result = verify_binder_zip(data.getvalue(), self.root)
                browser = self.offline(data.getvalue())
                self.assertTrue(result["digests_ok"] and browser["digests_ok"])
                self.assertFalse(result["integrity_ok"])
                self.assertFalse(result["clauses_ok"])
                self.assertFalse(browser["clauses_ok"])
                self.assertNotIn("reported_scan", result)
                self.assertEqual(result["clauses"], browser["clauses"])

    @unittest.skipUnless(shutil.which("node"), "Node required for offline verification")
    def test_reconciles_inventories_across_reports_independently_of_marker_order(self):
        from apps.autopilot.project_evidence import LICENSE_MARKERS
        from bootstrap.recon_signatures import MANIFEST_FILENAMES, VECTOR_DB_SIGNATURES
        from bootstrap.scan_findings import SDK_MARKERS

        self.sample()
        (self.site / "extra.ts").write_text("import sdk from '@anthropic-ai/sdk';")
        (self.site / "requirements.txt").write_text("openai")
        self.scan()
        for case in ("known_markers", "reorder", "disagree", "duplicate", "nonstring", "missing", "unknown", "manifest_type",
                     "manifest_count", "license_count", "duplicate_license", "storage"):
            with self.subTest(case=case):
                entries = self.members.copy()
                manifest = json.loads(entries["MANIFEST_SHA256.json"])
                for row in manifest["binder_deliverables"]:
                    name = "audit_binder/" + row["filename"]
                    doc = json.loads(entries[name])
                    obs = doc["observations"]
                    if case == "known_markers":
                        if "sdk_markers" in obs:
                            obs["sdk_markers"] = sorted(SDK_MARKERS)
                        if "storage_markers" in obs:
                            obs["storage_markers"] = sorted(VECTOR_DB_SIGNATURES)
                        if "manifest_types" in obs:
                            obs.update(manifest_count=len(MANIFEST_FILENAMES), manifest_types=list(MANIFEST_FILENAMES),
                                       license_markers=sorted(LICENSE_MARKERS))
                    if case == "unknown" and "sdk_markers" in obs:
                        obs["sdk_markers"] = ["unknown package"]
                    if case == "storage" and row["filename"].startswith("04_"):
                        obs["storage_markers"] = False
                    if row["filename"].startswith("02_"):
                        if case == "reorder":
                            obs["sdk_markers"].reverse()
                        elif case == "disagree":
                            obs["sdk_markers"] = ["replicate"]
                        elif case == "duplicate":
                            obs["sdk_markers"].append("openai")
                        elif case == "nonstring":
                            obs["sdk_markers"] = [{}]
                        elif case == "missing":
                            del obs["sdk_markers"]
                        elif case == "manifest_type":
                            obs["manifest_types"] = ["example.json"]
                        elif case == "manifest_count":
                            obs["manifest_count"] = 0
                        elif case == "license_count":
                            obs["other_license_marker_count"] = -1
                        elif case == "duplicate_license":
                            obs["license_markers"] = ["MIT", "MIT"]
                    entries[name] = json.dumps(doc).encode()
                    row.update(bytes=len(entries[name]), sha256=hashlib.sha256(entries[name]).hexdigest())
                entries["MANIFEST_SHA256.json"] = json.dumps(manifest).encode()
                data = BytesIO()
                with ZipFile(data, "w") as z:
                    for name, raw in entries.items():
                        z.writestr(name, raw)
                local = verify_binder_zip(data.getvalue(), self.root)
                offline = self.offline(data.getvalue())
                for report in (local, offline):
                    self.assertTrue(report["digests_ok"])
                    expected = case in ("known_markers", "reorder")
                    self.assertEqual(report["clauses_ok"], expected)
                    self.assertEqual("reported_scan" in report, expected)
                self.assertEqual(local["clauses"], offline["clauses"])

    @unittest.skipUnless(shutil.which("node"), "Node required for offline verification")
    def test_consistent_hashes_do_not_establish_plausible_scan_totals(self):
        self.sample()
        PersistentWormLedgerFIM(self.root).create_checkpoint()
        self.scan()
        self.assertTrue(self.verdict["integrity_ok"])
        self.assertEqual(self.offline(self.raw)["reported_scan"], self.verdict["reported_scan"])
        for case in ("media", "policy", "mixed", "result", "scope", "total", "percent", "stamp",
                     "oracle", "observations", "all_verified", "excluded", "null_row", "duplicate_row",
                     "state_type", "empty_action", "unknown_id", "extra_field", "long_title",
                     "wrong_state", "absent_media", "missing_prompt", "draft_reason", "blank_subject", "next_type",
                     "mapped", "workflow", "field_count", "unchecked_score", "unchecked_allowed", "unchecked_label"):
            with self.subTest(case=case):
                entries = self.members.copy()
                m = json.loads(entries["MANIFEST_SHA256.json"])
                e = m["scan_evidence"]
                prompts = e["project_checks"]
                if case == "null_row":
                    prompts[0] = None
                elif case == "duplicate_row":
                    prompts.append(prompts[0])
                elif case == "state_type":
                    prompts[0]["state"] = ["review"]
                elif case == "empty_action":
                    prompts[0]["action"] = "  "
                elif case == "unknown_id":
                    prompts[0]["id"] = "other"
                elif case == "extra_field":
                    prompts[0]["source_path"] = "sample.py"
                elif case == "long_title":
                    prompts[0]["title"] = "X" * 401
                elif case == "wrong_state":
                    prompts[0].update(id="manifest", state="observed")
                elif case == "absent_media":
                    e["media_count"] = 0
                elif case == "missing_prompt":
                    e["project_checks"] = [row for row in prompts if row["id"] != "media"]
                elif case == "media":
                    e["media_count"] = 42
                elif case == "policy":
                    e["policy_count"] = 42
                elif case == "mixed":
                    e.update(oversized_count=2, result="INCOMPLETE")
                elif case == "result":
                    e["result"] = "EMPTY"
                elif case == "scope":
                    m["scan_scope"]["folder_count"] = 5
                elif case == "total":
                    m["total_count"] = 100
                elif case == "percent":
                    m["completion_percent"] = 100
                elif case == "stamp":
                    m["last_organized_iso"] = "2026-02-30T00:00:00Z"
                elif case == "excluded":
                    m["excluded_deliverables"] = None
                for item in m["binder_deliverables"]:
                    name = "audit_binder/" + item["filename"]
                    doc = json.loads(entries[name])
                    doc.update(scan_evidence=e, scan_scope=m["scan_scope"], generated_at=m["last_organized_iso"])
                    obs = doc["observations"]
                    if item["filename"].startswith("01_") and case == "field_count":
                        obs["data_field_pattern_count"] = -1
                    if item["filename"].startswith("05_"):
                        if case == "mapped":
                            obs["mapped_framework_controls"] = 100
                        if case == "workflow":
                            obs["workflow_files"] = e["files_seen"] + 1
                    if item["filename"].startswith("03_"):
                        gate = doc["publish_gate_readiness"]
                        if case == "draft_reason":
                            doc["reason"] = "EMPTY"
                        if case == "blank_subject":
                            doc["subject"] = "  "
                        if case == "next_type":
                            doc["next_step"] = ["example"]
                        if case == "unchecked_score":
                            gate["readiness_score_pct"] = 100
                        if case == "unchecked_allowed":
                            gate["allowed"] = True
                        if case == "unchecked_label":
                            gate["status"] = "CHECKED"
                        if case == "oracle":
                            doc["iso_42001_controls_oracle"]["verified_count"] = 100
                        if case == "all_verified":
                            doc["iso_42001_controls_oracle"]["all_verified"] = True
                    if item["filename"].startswith("04_"):
                        doc["observations"]["media_files"] = 300 if case == "observations" else e["media_count"]
                    if item["filename"].startswith("01_"):
                        doc["observations"]["policy_documents"] = e["policy_count"]
                    entries[name] = json.dumps(doc).encode()
                    item.update(bytes=len(entries[name]), sha256=hashlib.sha256(entries[name]).hexdigest())
                entries["MANIFEST_SHA256.json"] = json.dumps(m).encode()
                data = BytesIO()
                with ZipFile(data, "w") as archive:
                    for name, content in entries.items():
                        archive.writestr(name, content)
                local = verify_binder_zip(data.getvalue(), self.root)
                offline = self.offline(data.getvalue())
                for report in (local, offline):
                    self.assertTrue(report["digests_ok"])
                    self.assertFalse(report["clauses_ok"])
                    self.assertFalse(report["integrity_ok"])
                    self.assertNotIn("reported_scan", report)
                self.assertEqual(local["clauses"], offline["clauses"])

    @unittest.skipUnless(shutil.which("node"), "Node required for offline verification")
    def test_checked_requirements_with_rounded_percentage_keep_both_totals(self):
        self.sample()
        original = AutopilotOrganizer._scan

        def checked(org):
            recon, pub, _, binding = original(org)
            return recon, pub, {"total_count": 3, "verified_count": 1, "all_verified": False}, binding

        with patch.object(AutopilotOrganizer, "_scan", checked):
            self.scan()
        self.assertEqual(self.m["completion_percent"], 33.33)
        self.assertEqual(self.verdict["reported_scan"]["verified_count"], 1)
        self.assertEqual(self.offline(self.raw)["reported_scan"], self.verdict["reported_scan"])

    @unittest.skipUnless(shutil.which("node"), "Node required for offline verification")
    def test_valid_selected_and_incomplete_scans_keep_their_counts(self):
        self.sample()
        saved = self.scan(limited=True, region="eu")
        for incomplete in (False, True):
            if incomplete:
                (self.site / "sample.py").write_bytes(bytes([255]))
                self.scan(again=saved["scan_scope"])
            self.assertEqual(self.m["scan_evidence"]["result"], "INCOMPLETE" if incomplete else "SELECTED_FOLDERS")
            report = self.offline(self.raw)
            self.assertEqual(report["reported_scan"], self.verdict["reported_scan"])
            self.assertEqual(report["clauses"], self.verdict["clauses"])

    @unittest.skipUnless(shutil.which("node"), "Node required for offline verification")
    def test_offline_verifier_reports_draft_and_no_embedded_history(self):
        self.sample()
        self.scan()
        report = self.offline(self.raw)
        self.assertTrue(report["project_review_draft"] and report["digests_ok"])
        self.assertEqual(report["clauses"], self.verdict["clauses"])
        self.assertEqual(report["worm_chain"]["reason"], "NO_EMBEDDED_SNAPSHOT")
        self.assertFalse(report["integrity_ok"])
