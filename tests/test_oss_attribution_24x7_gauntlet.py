#!/usr/bin/env python3
"""10-scenario 24/7 OSS License Attribution & Notice Engine v2 verification gauntlet.

Conformity: NOT CLAIMED. Exercises live AutopilotBackgroundWorker polling, SPDX 2.x/3.x AST,
Apache-2.0 §4(a)-(d), poisoned input defenses, quiescence settling, dual-CAS + single-use
step-up apply, case collisions, Windows reserved names, macOS TCC EPERM, and SPDX 3.0.1 / OSCAL 1.1.2.
"""

from __future__ import annotations

import errno
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from apps.autopilot.background_status import run_daemon
from apps.autopilot.binder_organizer import AutopilotBackgroundWorker
from apps.autopilot.oss_notice_applier import apply_oss_notices, cli_run_notices, preview_oss_notices
from apps.autopilot.oss_notice_synthesizer import MANIFEST_NAME, STAGED_SUBDIR, evaluate_oss_attribution_blocker, stage_oss_notices
from apps.autopilot.oss_staging_watcher import QuiescenceTracker, validate_staging_intake_root
from bootstrap.compliance_modes import is_shield_floor_reason
from bootstrap.project_installer import bootstrap_project
from bootstrap.publish_gate import evaluate_project_publish_readiness
from bootstrap.schema_valid_exporters import (
    export_oscal_1_1_2, export_spdx_3_0_1, validate_oscal_1_1_2_structure, validate_spdx_3_0_1_structure,
)
from engine import ScanContext
from engine.domains.supply_chain_and_code_engine import check_spdx_license, evaluate as eval_s2, scan_secrets, scan_unsafe_deserialization
from engine.integrity_ledger import PersistentWormLedgerFIM
from shields.oss_license_inventory import _canonical_slug, scan_oss_license_inventory
from shields.spdx_expression_ast import (
    AMBIGUOUS_NEEDS_COUNSEL, PERMISSIVE_ATTRIBUTION, RESTRICTED_BLOCKED,
    UNLICENSED_OR_CUSTOM_HOLD, WEAK_COPYLEFT_REVIEW, evaluate_spdx_expression, identify_license_text,
)

MIT_TEXT = (
    "MIT License\n\nCopyright (c) 2025 Demo Author\n"
    "Copyright (c) 2026 Second Contributor\n\n"
    "Permission is hereby granted, free of charge, to any person obtaining a copy "
    "of this software and associated documentation files (the \"Software\"), to deal "
    "in the Software without restriction, including without limitation the rights "
    "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies.\n"
)

APACHE_TEXT = (
    "Apache License\nVersion 2.0, January 2004\n"
    "TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION\n"
    "Copyright 2025 Upstream Apache Org\n"
)

GPL3_TEXT = "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n"
LGPL3_TEXT = "GNU LESSER GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n"


def _git_init(ws: Path) -> None:
    env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    subprocess.run(["git", "init", "-q", str(ws)], check=True, env=env)


def _bootstrap(ws: Path) -> None:
    _git_init(ws)
    bootstrap_project(ws, answers_override={
        "project_mode": "GREENFIELD",
        "compliance_tier": "shield",
        "core_values_mode": "statutory_floor_only",
        "covenant_confirmation": "I ACCEPT",
    })


def _approve_apply_ticket(ws: Path, bundle_sha: str, source_sha: str) -> str:
    ledger = PersistentWormLedgerFIM(ws)
    diff_sha = hashlib.sha256(f"oss:notices:apply|{bundle_sha}|{source_sha}".encode("utf-8")).hexdigest()
    tkt = ledger.spool_stepup_ticket("Apply OSS notices", diff_sha, "apply-oss-notices")
    time.sleep(1.55)
    ledger.approve_stepup_ticket(tkt, "apply-oss-notices", dwell_ms=1550.0)
    return tkt


def _preview_with_bases(ws: Path) -> tuple[dict, dict[str, str]]:
    code, prev = preview_oss_notices(ws)
    assert code == 200, prev
    return prev, {f["target_rel"]: f["base_workspace_sha256"] for f in prev["files"]}


def _approve_and_apply(ws: Path, prev: dict, bases: dict[str, str] | None = None, *, ticket_id: str | None = None) -> tuple[int, dict]:
    b = bases if bases is not None else {f["target_rel"]: f["base_workspace_sha256"] for f in prev["files"]}
    tkt = ticket_id if ticket_id is not None else _approve_apply_ticket(ws, prev["staged_bundle_sha256"], prev["source_inputs_sha256"])
    return apply_oss_notices(
        ws,
        expected_staged_bundle_sha256=prev["staged_bundle_sha256"],
        expected_source_inputs_sha256=prev["source_inputs_sha256"],
        expected_bases=b,
        ticket_id=tkt,
    )


def _write_pkg(ws: Path, rel: str, *, pkg_json: dict | None = None, license_text: str | None = None,
               notice_text: str | None = None, extra_files: dict[str, str] | None = None) -> Path:
    d = ws / rel
    d.mkdir(parents=True, exist_ok=True)
    if pkg_json is not None:
        (d / "package.json").write_text(json.dumps(pkg_json), encoding="utf-8")
    if license_text is not None:
        (d / "LICENSE").write_text(license_text, encoding="utf-8")
    if notice_text is not None:
        (d / "NOTICE").write_text(notice_text, encoding="utf-8")
    for k, v in (extra_files or {}).items():
        (d / k).write_text(v, encoding="utf-8")
    return d


class TestOssAttribution24x7Gauntlet(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="compliahead_oss_v2_")
        self.ws = Path(self._tmp.name).resolve()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_01_live_worker_detects_github_mit_drop_stages_and_clears_gate5(self) -> None:
        _bootstrap(self.ws)
        worker = AutopilotBackgroundWorker(self.ws, cpu_mode="balanced", poll_interval_sec=0.05, watch_scope="all_files")
        worker.start_worker()
        try:
            # Drop simulated GitHub MIT repo while worker polls live.
            _write_pkg(self.ws, "vendor/demo-mit", pkg_json={"name": "demo-mit", "version": "1.2.3", "license": "MIT"}, license_text=MIT_TEXT)
            manifest_path = self.ws / STAGED_SUBDIR / MANIFEST_NAME
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline and not manifest_path.is_file():
                time.sleep(0.05)
            self.assertTrue(manifest_path.is_file(), "Live background worker did not stage OSS notices manifest")
            self.assertFalse((self.ws / "THIRD_PARTY_NOTICES.md").exists(), "Background worker must never mutate root files")
            self.assertGreaterEqual(worker.cycles_completed, 1)
        finally:
            worker.terminate_worker()

        blocked = evaluate_project_publish_readiness(self.ws, command_line="git push")
        self.assertFalse(blocked["allowed"], blocked)
        self.assertTrue(any("GATE_5_MISSING_OSS_ATTRIBUTION" in r for r in blocked["blocking_reasons"]), blocked)

        prev, bases = _preview_with_bases(self.ws)
        code_a, applied = _approve_and_apply(self.ws, prev, bases)
        self.assertEqual(code_a, 200, applied)
        self.assertTrue(applied["fim_reseal_required"])
        notices = (self.ws / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
        self.assertIn("Conformity: NOT CLAIMED", notices)
        self.assertIn("Copyright (c) 2025 Demo Author", notices)
        self.assertIn("Copyright (c) 2026 Second Contributor", notices)
        self.assertTrue(any(p.startswith("licenses/vendored/demo-mit-") and p.endswith("/LICENSE.txt") for p in applied["written"]))

        after = evaluate_oss_attribution_blocker(self.ws)
        self.assertEqual(after["reasons"], [], after)

    def test_02_apache2_notice_and_modified_file_marker(self) -> None:
        _write_pkg(
            self.ws, "vendor/apache-lib",
            pkg_json={"name": "apache-lib", "version": "2.0.1", "license": "Apache-2.0"},
            license_text=APACHE_TEXT,
            notice_text="Upstream Apache NOTICE\nIncludes work from Example Foundation.\n",
            extra_files={"helper.py": "# Modified by Demo User on 2026-12-31\nx = 1\n"},
        )
        inv = scan_oss_license_inventory(self.ws)
        pkg = inv["packages"][0]
        self.assertTrue(pkg["apache_modified_files"])
        code, prev = preview_oss_notices(self.ws)
        self.assertEqual(code, 200, prev)
        self.assertTrue(any(f["target_rel"].endswith("/LICENSE.txt") for f in prev["files"]))
        self.assertTrue(any(f["target_rel"].endswith("/NOTICE.txt") for f in prev["files"]))
        blocker = evaluate_oss_attribution_blocker(self.ws, inv)
        self.assertTrue(any("GATE_5_APACHE_MODIFIED_FILES" in r for r in blocker["reasons"]), blocker)
        notices_md = (self.ws / STAGED_SUBDIR / (next(
            e["stage_file"] for e in json.loads((self.ws / STAGED_SUBDIR / MANIFEST_NAME).read_text(encoding="utf-8"))["entries"]
            if e["target_rel"] == "THIRD_PARTY_NOTICES.md"
        ))).read_text(encoding="utf-8")
        self.assertIn("MODIFIED_APACHE_FILE_NOTICE_REQUIRED", notices_md)
        self.assertIn("Apache-2.0 §4(d)", notices_md)
        self.assertIn("Upstream Apache NOTICE", notices_md)

    def test_03_spdx_boolean_ast_and_weak_copyleft_classification(self) -> None:
        mit_or_gpl = evaluate_spdx_expression("MIT OR GPL-3.0-only", commercial=True)
        self.assertTrue(mit_or_gpl["allowed"])
        self.assertEqual(mit_or_gpl["elected_license"], "MIT")
        self.assertEqual(mit_or_gpl["state"], PERMISSIVE_ATTRIBUTION)
        self.assertTrue(mit_or_gpl["dual_election_suggested"])

        and_nc = evaluate_spdx_expression("Apache-2.0 AND CC-BY-NC-4.0", commercial=True)
        self.assertFalse(and_nc["allowed"])
        self.assertEqual(and_nc["state"], RESTRICTED_BLOCKED)
        and_nc_noncomm = evaluate_spdx_expression("Apache-2.0 AND CC-BY-NC-4.0", commercial=False)
        self.assertEqual(and_nc_noncomm["state"], WEAK_COPYLEFT_REVIEW)

        cp = evaluate_spdx_expression("GPL-2.0-only WITH Classpath-exception-2.0", commercial=True)
        self.assertEqual(cp["state"], WEAK_COPYLEFT_REVIEW)
        self.assertTrue(cp["allowed"])

        lgpl = evaluate_spdx_expression("LGPL-3.0-only", commercial=True)
        self.assertEqual(lgpl["state"], WEAK_COPYLEFT_REVIEW)

        mpl = evaluate_spdx_expression("MPL-2.0", commercial=True)
        self.assertEqual(mpl["state"], WEAK_COPYLEFT_REVIEW)

        # Ensure substring bug ("gpl-3.0" inside "lgpl-3.0") cannot re-appear in publish_gate_evidence.
        from bootstrap.publish_gate_evidence import _token_matches_license
        self.assertFalse(_token_matches_license("LGPL-3.0-only", "gpl-3.0"))
        self.assertTrue(_token_matches_license("GPL-3.0-only", "gpl-3.0"))

        # BSD-4-Clause must beat BSD-3-Clause; CC-BY-4.0 OR MIT elects MIT (review=False).
        from shields.spdx_expression_ast import identify_license_text
        bsd4 = "Redistribution and use in source and binary forms ... all advertising materials mentioning features ... neither the name of"
        self.assertEqual(identify_license_text(bsd4), "BSD-4-Clause")
        cc_or_mit = evaluate_spdx_expression("CC-BY-4.0 OR MIT", commercial=True)
        self.assertEqual(cc_or_mit["elected_license"], "MIT")
        self.assertFalse(cc_or_mit["review_required"])

    def test_04_unlicensed_and_raycast_metadata_text_conflict(self) -> None:
        _write_pkg(self.ws, "vendor/mystery", extra_files={"lib.py": "x = 1\n"})
        _write_pkg(self.ws, "vendor/conflict-pkg", pkg_json={"name": "conflict-pkg", "version": "0.1.0", "license": "MIT"}, license_text=APACHE_TEXT)
        inv = scan_oss_license_inventory(self.ws)
        by_name = {p["name"]: p for p in inv["packages"]}
        self.assertEqual(by_name["mystery"]["state"], UNLICENSED_OR_CUSTOM_HOLD)
        self.assertEqual(by_name["conflict-pkg"]["state"], AMBIGUOUS_NEEDS_COUNSEL)
        self.assertIn("LICENSE_METADATA_TEXT_CONFLICT", by_name["conflict-pkg"]["conflicts"])
        # Secondary LICENSE.GPL next to MIT LICENSE must flag LICENSE_MULTI_FILE_CONFLICT.
        _write_pkg(self.ws, "vendor/dual-conflict", pkg_json={"name": "dual-conflict", "version": "1.0", "license": "MIT"},
                   license_text=MIT_TEXT, extra_files={"LICENSE.GPL": GPL3_TEXT})
        # LGPL-3.0-or-later declared with LGPL-3.0 text must NOT trigger false conflict.
        _write_pkg(self.ws, "vendor/lgpl-later", pkg_json={"name": "lgpl-later", "version": "1.0", "license": "LGPL-3.0-or-later"},
                   license_text=LGPL3_TEXT)
        inv2 = scan_oss_license_inventory(self.ws)
        by2 = {p["name"]: p for p in inv2["packages"]}
        self.assertIn("LICENSE_MULTI_FILE_CONFLICT", by2["dual-conflict"]["conflicts"])
        self.assertEqual(by2["lgpl-later"]["conflicts"], [])
        blocker = evaluate_oss_attribution_blocker(self.ws, inv)
        self.assertTrue(any("GATE_5_UNLICENSED_OR_CUSTOM_HOLD" in r for r in blocker["reasons"]), blocker)
        self.assertTrue(any("GATE_5_LICENSE_CONFLICT_OR_AMBIGUOUS" in r for r in blocker["reasons"]), blocker)

    def test_05_poisoned_inputs_traversal_symlink_hardlink_injection_homoglyph(self) -> None:
        outside = self.ws / "secret_outside.txt"
        outside.write_text("SECRET_DO_NOT_READ\n", encoding="utf-8")
        evil = _write_pkg(
            self.ws, "vendor/evil",
            pkg_json={"name": "../../evil<script>alert(1)</script>\x1b[31m\u202e", "version": "1.0", "license": "MIT"},
            notice_text="```text\n[click](https://evil.example)\n````\n<img src=x>\x1b[2J\u202e\n",
        )
        # Symlink LICENSE must be skipped.
        (evil / "LICENSE").symlink_to(outside)
        # Hardlink LICENSE_COPY must be skipped (st_nlink > 1).
        os.link(outside, evil / "LICENSE_COPY")
        inv = scan_oss_license_inventory(self.ws)
        pkg = inv["packages"][0]
        self.assertEqual(pkg["license_text"], "")
        self.assertNotIn("SECRET_DO_NOT_READ", pkg["notice_text"])

        homoglyph = evaluate_spdx_expression("G\u0420L-3.0", commercial=True)  # Cyrillic Р
        self.assertEqual(homoglyph["state"], AMBIGUOUS_NEEDS_COUNSEL)
        self.assertEqual(homoglyph["reason"], "UNVERIFIED_LICENSE_HOMOGLYPH")

        manifest = stage_oss_notices(self.ws, inventory=inv)
        md_stage = next(e["stage_file"] for e in manifest["entries"] if e["target_rel"] == "THIRD_PARTY_NOTICES.md")
        md = (self.ws / STAGED_SUBDIR / md_stage).read_text(encoding="utf-8")
        self.assertNotIn("<script>", md)
        self.assertNotIn("\x1b[", md)
        self.assertNotIn("\u202e", md)
        self.assertIn("`````text", md)  # Dynamic fence strictly longer than 4 backticks.
        self.assertTrue(all(".." not in e["target_rel"] for e in manifest["entries"]))
        # Symlinked LICENSE must be recorded in skipped_unreadable and block Gate 5.
        self.assertTrue(pkg["skipped_unreadable"], pkg)
        self.assertTrue(any("GATE_5_UNREADABLE_LICENSE_FILE" in r for r in evaluate_oss_attribution_blocker(self.ws, inv)["reasons"]))
        # Supply-chain engine must emit UNVERIFIED_LICENSE_HOMOGLYPH and RESTRICTED_COPYLEFT_LICENSE for BUSL-1.1.
        ctx_h = ScanContext(action_type="CLI_AUDIT", tool_name="scan", target_path="a.py", content_text="SPDX-License-Identifier: G\u0420L-3.0\n", governance_profile="shield")
        self.assertTrue(any(f.code == "UNVERIFIED_LICENSE_HOMOGLYPH" for f in eval_s2(ctx_h, {})))
        ctx_b = ScanContext(action_type="CLI_AUDIT", tool_name="scan", target_path="package.json", content_text='{"license": "BUSL-1.1"}', governance_profile="shield")
        self.assertTrue(any(f.code == "RESTRICTED_COPYLEFT_LICENSE" for f in eval_s2(ctx_b, {})))

    def test_06_quiescence_tracker_waits_for_partial_downloads_and_git_lock(self) -> None:
        stage = self.ws / "incoming"
        stage.mkdir()
        (stage / "repo.crdownload").write_text("partial", encoding="utf-8")
        tracker = QuiescenceTracker(required_stable_polls=2)
        self.assertFalse(tracker.observe(stage)["settled"])
        (stage / "repo.crdownload").unlink()
        git_dir = stage / ".git"
        git_dir.mkdir()
        (git_dir / "index.lock").write_text("", encoding="utf-8")
        obs_lock = tracker.observe(stage)
        self.assertFalse(obs_lock["settled"])
        self.assertEqual(obs_lock["reason"], "ACTIVE_MUTATION_MARKERS")
        (git_dir / "index.lock").unlink()
        (stage / "README.md").write_text("hello", encoding="utf-8")
        self.assertFalse(tracker.observe(stage)["settled"])  # poll 1
        self.assertTrue(tracker.observe(stage)["settled"])   # poll 2 identical

    def test_07_dual_cas_anti_clobber_ticket_replay_and_backup(self) -> None:
        _bootstrap(self.ws)
        _write_pkg(self.ws, "vendor/mit-cas", pkg_json={"name": "mit-cas", "version": "1.0.0", "license": "MIT"}, license_text=MIT_TEXT)
        (self.ws / "THIRD_PARTY_NOTICES.md").write_text("# Human Notice\n", encoding="utf-8")
        prev, bases = _preview_with_bases(self.ws)

        # Human edits target after preview -> 409 TARGET_CHANGED_SINCE_PREVIEW
        (self.ws / "THIRD_PARTY_NOTICES.md").write_text("# Human Notice\nEdited!\n", encoding="utf-8")
        c_stale, b_stale = _approve_and_apply(self.ws, prev, bases)
        self.assertEqual(c_stale, 409, b_stale)
        self.assertEqual(b_stale["error"], "TARGET_CHANGED_SINCE_PREVIEW")

        # Fresh preview + apply succeeds & writes backup, then replay is blocked.
        prev2, bases2 = _preview_with_bases(self.ws)
        tkt = _approve_apply_ticket(self.ws, prev2["staged_bundle_sha256"], prev2["source_inputs_sha256"])
        c_ok, b_ok = _approve_and_apply(self.ws, prev2, bases2, ticket_id=tkt)
        self.assertEqual(c_ok, 200, b_ok)
        backup = self.ws / b_ok["backup_dir"] / "THIRD_PARTY_NOTICES.md"
        self.assertTrue(backup.is_file())
        self.assertIn("Edited!", backup.read_text(encoding="utf-8"))

        # Replay same single-use ticket -> 403
        bases3 = {f["target_rel"]: f["staged_sha256"] for f in prev2["files"]}
        c_rep, b_rep = _approve_and_apply(self.ws, prev2, bases3, ticket_id=tkt)
        self.assertEqual(c_rep, 403, b_rep)
        self.assertIn("REPLAY", b_rep["error"].upper())

    def test_08_case_collision_windows_reserved_name_and_crlf_equivalence(self) -> None:
        # Case collision simulated deterministically via mock only if FS is case-insensitive.
        _write_pkg(self.ws, "vendor/CON", pkg_json={"name": "CON", "version": "1.0.0", "license": "MIT"}, license_text=MIT_TEXT.replace("\n", "\r\n"))
        inv = scan_oss_license_inventory(self.ws)
        self.assertEqual(inv["packages"][0]["slug"], "pkg-con")
        prev, bases = _preview_with_bases(self.ws)
        _bootstrap(self.ws)
        c_ok, b_ok = _approve_and_apply(self.ws, prev, bases)
        self.assertEqual(c_ok, 200, b_ok)
        # Convert written notice to CRLF -> canonical LF equivalence keeps blocker empty.
        tp = self.ws / "THIRD_PARTY_NOTICES.md"
        tp.write_bytes(tp.read_text(encoding="utf-8").replace("\n", "\r\n").encode("utf-8"))
        self.assertEqual(evaluate_oss_attribution_blocker(self.ws)["reasons"], [])

        # Explicit case-collision detection gate.
        fake_inv = {**inv, "case_collisions": ["vendor/pkg<->vendor/Pkg"]}
        col_blocker = evaluate_oss_attribution_blocker(self.ws, fake_inv)
        self.assertTrue(any("GATE_5_OSS_CASE_COLLISION" in r for r in col_blocker["reasons"]), col_blocker)

        # Internal '..' in package name must collapse cleanly (never 400 INVALID_NOTICE_TARGET).
        self.assertNotIn("..", _canonical_slug("foo..bar"))
        self.assertFalse(_canonical_slug("a" * 63 + ".txt").endswith("."))
        # Skip mode must NOT bypass unlicensed/conflict/missing-OSS/Apache §4(b) blockers.
        for prefix in ("GATE_5_MISSING_OSS_ATTRIBUTION", "GATE_5_UNLICENSED_OR_CUSTOM_HOLD", "GATE_5_LICENSE_CONFLICT_OR_AMBIGUOUS", "GATE_5_UNREADABLE_LICENSE_FILE", "GATE_5_APACHE_MODIFIED_FILES"):
            self.assertTrue(is_shield_floor_reason(f"{prefix}: x"), prefix)

    def test_09_macos_tcc_eperm_graceful_degradation(self) -> None:
        target = self.ws / "downloads_mock"
        target.mkdir()
        with mock.patch("apps.autopilot.oss_staging_watcher.os.open", side_effect=PermissionError(errno.EPERM, "Operation not permitted")):
            res = validate_staging_intake_root(target)
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "TCC_ACCESS_DENIED")
        self.assertTrue(res["tcc_denied"])

        buf = io.StringIO()
        args = SimpleNamespace(id="", cpu_mode="balanced", watch_scope="all_files")
        with mock.patch("apps.autopilot.binder_organizer.get_or_create_background_worker", side_effect=PermissionError(errno.EPERM, "Operation not permitted")):
            with redirect_stdout(buf):
                rc = run_daemon(self.ws, self.ws, args)
        self.assertEqual(rc, 0, buf.getvalue())
        self.assertEqual(json.loads(buf.getvalue())["status"], "TCC_ACCESS_DENIED")

    def test_10_spdx_3_0_1_and_oscal_1_1_2_oss_exports(self) -> None:
        _write_pkg(self.ws, "vendor/mit-exp", pkg_json={"name": "mit-exp", "version": "3.0.0", "license": "MIT"}, license_text=MIT_TEXT)
        _write_pkg(self.ws, "vendor/gpl-exp", pkg_json={"name": "gpl-exp", "version": "1.0.0", "license": "GPL-3.0-only"}, license_text=GPL3_TEXT)
        _write_pkg(self.ws, "vendor/unlic-exp", extra_files={"a.py": "pass\n"})
        _write_pkg(self.ws, "vendor/conf-exp", pkg_json={"name": "conf-exp", "version": "1.0.0", "license": "MIT"}, license_text=APACHE_TEXT)

        spdx = export_spdx_3_0_1(self.ws)
        self.assertEqual(validate_spdx_3_0_1_structure(spdx), [], spdx)
        nodes_by_id = {n["spdxId"]: n for n in spdx["@graph"] if "spdxId" in n}
        pkgs = {n["name"]: n for n in spdx["@graph"] if n.get("type") == "software_Package"}
        rels = [n for n in spdx["@graph"] if n.get("type") == "Relationship"]
        def _lic_for(pkg_name: str, rtype: str) -> str:
            pid = pkgs[pkg_name]["spdxId"]
            r = next(x for x in rels if x["from"] == pid and x["relationshipType"] == rtype)
            target = nodes_by_id[r["to"][0]]
            return "NOASSERTION" if target["type"] == "expandedlicensing_NoAssertionLicense" else target["simplelicensing_licenseExpression"]
        self.assertEqual(_lic_for("mit-exp", "hasDeclaredLicense"), "MIT")
        self.assertEqual(_lic_for("mit-exp", "hasConcludedLicense"), "MIT")
        self.assertIn("Copyright (c) 2025 Demo Author", pkgs["mit-exp"]["software_copyrightText"])
        self.assertEqual(_lic_for("conf-exp", "hasConcludedLicense"), "NOASSERTION")

        oscal = export_oscal_1_1_2(self.ws)
        self.assertEqual(validate_oscal_1_1_2_structure(oscal), [], oscal)
        self.assertTrue(oscal["assessment-results"]["back-matter"]["resources"])
        findings = oscal["assessment-results"]["results"][0]["findings"]
        self.assertTrue(all(f["target"]["status"]["state"] == "not-satisfied" for f in findings), findings)
        joined = json.dumps(findings)
        self.assertIn("restricted-copyleft-or-nc-license", joined)
        self.assertIn("license-conflict", joined)
        self.assertIn("unlicensed-or-unknown-dependency", joined)

    def test_11_raycast_mit_bundle_macos_cli_and_mcpb_tools_parity(self) -> None:
        import zipfile
        from mcp.nomos_mcp_server import MCP_TOOLS_SPEC
        from scripts.build_extension_archives import build_ide_and_raycast_archives, build_raycast_store_submission_bundle
        from scripts.build_macos_app_bundle import cli_build_macos_app
        from scripts.category_b_domain_and_store_preflight import _check_raycast

        dist = self.ws / "dist"
        dist.mkdir()
        rc_std = build_ide_and_raycast_archives(REPO_ROOT, dist)
        rc_store = build_raycast_store_submission_bundle(REPO_ROOT, dist)
        for zpath, is_store in ((Path(rc_std["raycast_zip_path"]), False), (Path(rc_store["raycast_store_zip_path"]), True)):
            with zipfile.ZipFile(zpath) as zf:
                lic_txt = zf.read("LICENSE").decode("utf-8")
                self.assertIn("MIT License", lic_txt)
                self.assertNotIn("Apache License", lic_txt)
                self.assertEqual(_check_raycast(zf, is_store), [], zpath.name)

        bad_zip = self.ws / "bad_raycast.zip"
        with zipfile.ZipFile(bad_zip, "w") as zf:
            zf.writestr("package.json", json.dumps({"license": "MIT"}))
            zf.writestr("LICENSE", APACHE_TEXT)
        with zipfile.ZipFile(bad_zip) as zf:
            self.assertIn("RAYCAST_LICENSE_FILE_CONFLICT", _check_raycast(zf, False))

        help_buf = io.StringIO()
        with redirect_stdout(help_buf):
            self.assertEqual(cli_build_macos_app(["--help"]), 0)
        self.assertIn("--output-dir", help_buf.getvalue())

        out_dir = self.ws / "mac_out"
        build_buf = io.StringIO()
        with redirect_stdout(build_buf):
            self.assertEqual(cli_build_macos_app(["--manifest-only", "--output-dir", str(out_dir), "--workspace", str(REPO_ROOT)]), 0)
        self.assertTrue((out_dir / "CompliAheadVerifier.app" / "Contents" / "Info.plist").is_file())

        man = json.loads((REPO_ROOT / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual([t["name"] for t in man["tools"]], [t["name"] for t in MCP_TOOLS_SPEC])
        self.assertEqual(len(man["tools"]), 9)

    def test_12_redteam_spdx_mpl2_dos_grammar_and_pem_secrets(self) -> None:
        mpl_text = (
            'Mozilla Public License Version 2.0\n1.12. "Secondary Licenses" means either the '
            "GNU General Public License, Version 2.0, the GNU Lesser General Public License, Version 2.1, "
            "or the GNU Affero General Public License, Version 3.0.\n"
        )
        self.assertEqual(identify_license_text(mpl_text), "MPL-2.0")
        self.assertEqual(identify_license_text(GPL3_TEXT + " or (at your option) any later version"), "GPL-3.0-or-later")
        self.assertEqual(identify_license_text("Creative Commons Attribution-NonCommercial-ShareAlike 4.0"), "CC-BY-NC-SA-4.0")

        deep = evaluate_spdx_expression("(" * 300 + "MIT" + ")" * 300)
        self.assertEqual(deep["reason"], "SPDX_MAX_DEPTH_EXCEEDED")
        self.assertEqual(evaluate_spdx_expression("DocumentRef-spdx-tool-1.2:LicenseRef-MIT-Style-2")["state"], AMBIGUOUS_NEEDS_COUNSEL)
        self.assertEqual(evaluate_spdx_expression("DocumentRef-spdx-tool-1.2:LicenseRef-MIT-Style-2")["reason"], "UNKNOWN_SPDX_ID")
        self.assertEqual(evaluate_spdx_expression("(MIT OR GPL-3.0-only) WITH Classpath-exception-2.0")["reason"], "SPDX_SYNTAX_ERROR")
        self.assertEqual(evaluate_spdx_expression("MIT+++")["reason"], "SPDX_SYNTAX_ERROR")

        rules = json.loads((REPO_ROOT / "standards" / "domain_rules.json").read_text(encoding="utf-8"))
        pem = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIE...\n"
        self.assertTrue(any(f.code == "HARDCODED_SECRET_DETECTED" for f in scan_secrets(pem, rules)))
        self.assertTrue(check_spdx_license("MIT AND GPL-3.0-only", rules))
        self.assertTrue(check_spdx_license("MIT/GPL-3.0", rules))
        ctx_or = ScanContext(action_type="CLI_AUDIT", tool_name="scan", target_path="package.json", content_text='{"license": "MIT OR GPL-3.0-only"}', governance_profile="shield")
        self.assertFalse(any(f.code == "RESTRICTED_COPYLEFT_LICENSE" for f in eval_s2(ctx_or, rules)))
        self.assertTrue(scan_unsafe_deserialization("pickle.load(fh)", rules))
        self.assertTrue(scan_unsafe_deserialization("from pickle import loads\nloads(x)", rules))
        self.assertTrue(scan_unsafe_deserialization("const a = torch.load(evil);\nconst b = torch.load(ok, weights_only=True);", rules))
        self.assertFalse(scan_unsafe_deserialization("yaml.load(data, yaml.SafeLoader)", rules))

    def test_13_redteam_inventory_dual_apache_lockfiles_and_watcher(self) -> None:
        _write_pkg(self.ws, "vendor/dual-rust", pkg_json={"name": "dual-rust", "version": "1.0.0", "license": "Apache-2.0 OR MIT"},
                   extra_files={"LICENSE-APACHE": APACHE_TEXT, "LICENSE-MIT": MIT_TEXT})
        _write_pkg(self.ws, "vendor/ap-sub", pkg_json={"name": "ap-sub", "version": "1.0.0", "license": "Apache-2.0"}, license_text=APACHE_TEXT)
        sub = self.ws / "vendor/ap-sub/src"
        sub.mkdir()
        (sub / "mod.py").write_text("# Modified by Tester\n", encoding="utf-8")
        (self.ws / "package-lock.json").write_text(json.dumps({"lockfileVersion": 1, "dependencies": {"evil-busl": {"version": "1.0.0", "license": "BUSL-1.1"}}}), encoding="utf-8")
        (self.ws / "requirements.txt").write_text("uvicorn[standard]==0.30.0\nrequests>=2.31.0\n", encoding="utf-8")
        inv = scan_oss_license_inventory(self.ws)
        by_name = {p["name"]: p for p in inv["packages"]}
        self.assertEqual(by_name["dual-rust"]["conflicts"], [])
        self.assertTrue(by_name["ap-sub"]["apache_modified_files"])
        self.assertEqual(by_name["evil-busl"]["state"], RESTRICTED_BLOCKED)
        self.assertIn("uvicorn", by_name)
        self.assertIn("requests", by_name)
        blocker = evaluate_oss_attribution_blocker(self.ws, inv)
        self.assertTrue(any("GATE_3_FORBIDDEN_LICENSE" in r and "evil-busl" in r for r in blocker["reasons"]), blocker)

        _write_pkg(self.ws, "vendor/bin-lic", pkg_json={"name": "bin-lic", "version": "1.0.0", "license": "MIT"})
        (self.ws / "vendor/bin-lic/LICENSE").write_bytes(b"MIT\x00\x01\x02")
        self.assertTrue(any("BINARY_FILE_SKIPPED" in s for p in scan_oss_license_inventory(self.ws)["packages"] if p["name"] == "bin-lic" for s in p["skipped_unreadable"]))

        missing = self.ws / "does_not_exist"
        tr = QuiescenceTracker(required_stable_polls=2)
        self.assertFalse(tr.observe(missing)["settled"])
        self.assertFalse(tr.observe(missing)["settled"])
        yarn_dir = self.ws / "yarn_ws"
        yarn_dir.mkdir()
        (yarn_dir / ".yarn-integrity").write_text("{}", encoding="utf-8")
        tr2 = QuiescenceTracker(required_stable_polls=2)
        self.assertFalse(tr2.observe(yarn_dir)["settled"])
        self.assertTrue(tr2.observe(yarn_dir)["settled"])
        self.assertEqual(validate_staging_intake_root("")["status"], "EMPTY_PATH")

    def test_14_redteam_applier_rollback_sanitization_routes_and_surfaces(self) -> None:
        from apps.command_center.autopilot_detail_routes import dispatch_autopilot_detail_post
        from scripts.build_extension_archives import build_browser_mv3_archives
        from scripts.build_macos_app_bundle import cli_build_macos_app
        from scripts.category_b_domain_and_store_preflight import _check_raycast

        _bootstrap(self.ws)
        _write_pkg(self.ws, "vendor/ansi-lic", pkg_json={"name": "ansi-lic", "version": "1.0.0", "license": "MIT"}, license_text=MIT_TEXT + "\x1b[2J\u202e")
        # Read-only status must not create staged manifest when absent.
        status_buf = io.StringIO()
        with redirect_stdout(status_buf):
            rc_st = cli_run_notices(["status", "--workspace", str(self.ws)])
        self.assertEqual(rc_st, 0)
        self.assertFalse((self.ws / STAGED_SUBDIR / MANIFEST_NAME).exists())

        prev, bases = _preview_with_bases(self.ws)
        lic_entry = next(e for e in json.loads((self.ws / STAGED_SUBDIR / MANIFEST_NAME).read_text(encoding="utf-8"))["entries"] if e["target_rel"].endswith("/LICENSE.txt"))
        staged_lic = (self.ws / STAGED_SUBDIR / lic_entry["stage_file"]).read_text(encoding="utf-8")
        self.assertNotIn("\x1b[", staged_lic)
        self.assertNotIn("\u202e", staged_lic)

        # Studio route validation: null ticket_id -> 403; non-dict expected_bases -> 400.
        studio_stub = SimpleNamespace(workspace_root=self.ws, _safe_json=lambda obj, code=200: (code, {}, json.dumps(obj).encode("utf-8")))
        self.assertEqual(dispatch_autopilot_detail_post(studio_stub, "/api/autopilot/oss-notices/apply", {"ticket_id": None})[0], 403)
        self.assertEqual(dispatch_autopilot_detail_post(studio_stub, "/api/autopilot/oss-notices/apply", {"ticket_id": "TKT-1", "expected_bases": []})[0], 400)

        # Partial apply rollback when 2nd write fails.
        orig_write = __import__("apps.autopilot.oss_notice_applier", fromlist=["write_regular_file_atomic"]).write_regular_file_atomic
        calls = {"n": 0}
        def _fail_second(*a, **kw):
            calls["n"] += 1
            if calls["n"] == 2:
                raise OSError("disk full")
            return orig_write(*a, **kw)
        with mock.patch("apps.autopilot.oss_notice_applier.write_regular_file_atomic", side_effect=_fail_second):
            with self.assertRaises(OSError):
                _approve_and_apply(self.ws, prev, bases)
        self.assertFalse((self.ws / "THIRD_PARTY_NOTICES.md").exists())

        # macOS CLI rejects symlink --output-dir, empty, and flag-like values.
        real_out = self.ws / "real_out"
        real_out.mkdir()
        sym_out = self.ws / "sym_out"
        sym_out.symlink_to(real_out)
        self.assertEqual(cli_build_macos_app(["--manifest-only", "--workspace", str(REPO_ROOT), "--output-dir", str(sym_out)]), 2)
        self.assertEqual(cli_build_macos_app(["--manifest-only", "--output-dir", ""]), 2)
        self.assertEqual(cli_build_macos_app(["--manifest-only", "--output-dir", "-h"]), 2)

        # MV3 archive builder rejects symlinked root LICENSE.
        fake_ws = self.ws / "fake_mv3"
        (fake_ws / "platforms/browser_extension").mkdir(parents=True)
        (fake_ws / "governance").mkdir(parents=True)
        (fake_ws / "governance/brand_tokens.json").write_text((REPO_ROOT / "governance/brand_tokens.json").read_text(encoding="utf-8"), encoding="utf-8")
        for fn in ("manifest.chrome.json", "manifest.firefox.json"):
            (fake_ws / "platforms/browser_extension" / fn).write_text(json.dumps({"manifest_version": 3}), encoding="utf-8")
        (fake_ws / "LICENSE").symlink_to(real_out)
        with self.assertRaises(PermissionError):
            build_browser_mv3_archives(fake_ws, real_out)

        # _check_raycast accepts line-wrapped MIT text.
        wrapped_zip = self.ws / "wrapped_rc.zip"
        with zipfile.ZipFile(wrapped_zip, "w") as zf:
            zf.writestr("package.json", json.dumps({"license": "MIT"}))
            zf.writestr("LICENSE", "MIT License\nPermission is hereby granted, free of\ncharge, to any person.\n")
        with zipfile.ZipFile(wrapped_zip) as zf:
            self.assertEqual(_check_raycast(zf, False), [])


if __name__ == "__main__":
    unittest.main()
