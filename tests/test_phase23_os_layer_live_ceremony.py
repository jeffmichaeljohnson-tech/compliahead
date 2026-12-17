#!/opt/homebrew/bin/python3 -I
"""
Phase 23 Live Release Ceremony Suite (`tests/test_phase23_os_layer_live_ceremony.py`).

Live loopback `GET /api/os-layer/snapshot` and CSRF-guarded `POST /api/os-layer/verify-release-snapshot`
against sealed temporary workspaces (clean `200`, mid-review drift `409`, fail-closed ledger errors), the
`os_layer.js` static contracts, and live plus offline DOM ceremony runs through the Phase 18 node harness.
"""

from __future__ import annotations

import json, shutil, subprocess, sys, tempfile, threading, time, unittest, urllib.error, urllib.request  # noqa: E401
from pathlib import Path

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

ROOT = Path(__file__).resolve().parents[1]
for extra in (str(ROOT), str(ROOT / "tests")):
    if extra not in sys.path:
        sys.path.insert(0, extra)

from apps.autopilot.binder_organizer import binder_synthesis_lock, deregister_background_worker  # noqa: E402
from apps.command_center.http_transport import create_command_center_http_server  # noqa: E402
from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
from test_phase18_full_surface_wiring import NODE_HARNESS, _free_port, _page_tree  # noqa: E402

STATIC = ROOT / "apps/command_center/static"
SNAPSHOT = "/api/os-layer/snapshot"
VERIFY = "/api/os-layer/verify-release-snapshot"
NODE = shutil.which("node") or "/opt/homebrew/bin/node"
HOSTILE_SUMMARY = "Release v23\x1b[2J\u202eesaeler\u200b"
WARM_ROUTES = ("/api/bootstrap-meta", "/api/autopilot/status", "/api/readiness-live?cmd=git%20push", SNAPSHOT)


class _Live:
    """A real Command Center on a free loopback port over a sealed temporary workspace."""

    def __init__(self, ws: Path, seal: bool = True) -> None:
        (ws / "src").mkdir()
        (ws / "notes").mkdir()
        (ws / "src/app.py").write_text("print('release candidate')\n", encoding="utf-8")
        (ws / "notes/review.md").write_text("review notes\n", encoding="utf-8")
        self.ws = ws
        self.base = f"http://localhost:{_free_port()}"
        port = int(self.base.rsplit(":", 1)[1])
        self.server, self.studio = create_command_center_http_server(port=port, workspace_root=ws)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.ledger = PersistentWormLedgerFIM(ws)
        for route in WARM_ROUTES:
            self.raw("GET", route)
        self.anchor = self.ledger.create_checkpoint("PHASE23_TEST_SEAL") if seal else {}

    def close(self) -> None:
        deregister_background_worker(self.ws)
        self.server.shutdown(); self.server.server_close()
        if (auto := self.ws / ".nomos42_data/autopilot").is_dir():
            with binder_synthesis_lock(self.ws, auto): pass
        if (self.ws / ".nomos42_data").is_dir():
            with self.ledger._locked_db(): pass

    def raw(self, method: str, path: str, data: bytes | None = None, headers: dict | None = None) -> tuple[int, dict]:
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=60) as res:
                return res.status, json.loads(res.read() or b"{}")
        except urllib.error.HTTPError as err:
            with err:
                return err.code, json.loads(err.read() or b"{}")

    def verify(self, payload: dict, csrf: str | None = "", extra: dict | None = None) -> tuple[int, dict]:
        hdrs = {"Content-Type": "application/json", **(extra or {})}
        if csrf is not None:
            hdrs["X-CompliAhead-CSRF"] = csrf or self.studio.csrf_token
        return self.raw("POST", VERIFY, json.dumps(payload).encode("utf-8"), hdrs)

    def expected(self, snap: dict) -> dict:
        return {
            "expected_seq_no": snap["seq_no"],
            "expected_merkle_root": snap["merkle_root"],
            "expected_workspace_digest": snap["workspace_digest"],
        }


class _LiveCase(unittest.TestCase):
    seal = True

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.live = _Live(Path(self._tmp.name), seal=self.seal)

    def tearDown(self) -> None:
        self.live.close()
        for attempt in range(40):
            try: self._tmp.cleanup(); return
            except PermissionError:
                if attempt == 39: raise
                time.sleep(0.05)

    def snapshot(self) -> dict:
        code, body = self.live.raw("GET", SNAPSHOT)
        self.assertEqual(code, 200, body)
        return body


class TestLiveSnapshot(_LiveCase):
    def test_snapshot_reports_the_real_worm_anchor_and_no_drift(self) -> None:
        snap = self.snapshot()
        anchor = json.loads(self.live.ledger.anchor_path.read_text(encoding="utf-8"))
        self.assertTrue(snap["anchor_present"])
        self.assertEqual(anchor["seq_no"], self.live.anchor["seq_no"])
        for key in ("seq_no", "merkle_root", "chain_tip_hash"):
            self.assertEqual(snap[key], anchor[key])
        self.assertRegex(snap["workspace_digest"], r"^[0-9a-f]{64}$")
        self.assertEqual((snap["workspace_drift"], snap["drift_alerts"]), (False, []))
        self.assertEqual((snap["active_write_lease"], snap["sealed_checkpoint_count"]), ([], 1))
        self.assertTrue({"active_governance_profile", "governance_profile_status"} <= snap.keys())
        self.assertFalse(snap["conformity_claimed"])

    def test_pending_tickets_are_rendered_with_tty_visible_text(self) -> None:
        tkt = self.live.ledger.spool_stepup_ticket(HOSTILE_SUMMARY, "ab" * 32, "PUBLISH\x07_RELEASE")
        snap = self.snapshot()
        self.assertEqual(snap["pending_stepup_ticket_count"], 1)
        row = snap["pending_stepup_tickets"][0]
        self.assertEqual(row["ticket_id"], tkt)
        self.assertEqual(row["action_summary"], "Release v23\\x1b[2J\\u202eesaeler\\u200b")
        self.assertEqual(row["semantic_target"], "PUBLISH\\x07_RELEASE")
        blob = json.dumps(snap, ensure_ascii=False)
        for raw in ("\x1b", "\u202e", "\u200b", "\x07"):
            self.assertNotIn(raw, blob)

    def test_snapshot_reports_lease_and_live_drift(self) -> None:
        self.live.ledger.set_scoped_write_lease(["notes/**"], "phase23-review")
        (self.live.ws / "src/app.py").write_text("print('changed')\n", encoding="utf-8")
        snap = self.snapshot()
        self.assertEqual(snap["active_write_lease"], ["notes/**"])
        self.assertTrue(snap["workspace_drift"])
        self.assertIn("RED_FLAG_FILE_MODIFIED:src/app.py", snap["drift_alerts"])
        self.assertEqual((self.live.ws / "src/app.py").read_text(encoding="utf-8"), "print('changed')\n")

    def test_unreadable_ledger_fails_closed_with_a_json_reply(self) -> None:
        snap = self.snapshot()
        self.live.ledger.lease_path.write_text("{not json", encoding="utf-8")
        bad = self.snapshot()
        self.assertTrue(bad["workspace_drift"])
        self.assertEqual(bad["drift_alerts"], ["RED_FLAG_INVALID_OR_EXPIRED_WRITE_LEASE"])
        code, body = self.live.verify(self.live.expected(snap))
        self.assertEqual(code, 409, body)
        self.assertIn("WORKSPACE_DRIFT", body["reasons"])
        self.assertEqual(self.live.raw("GET", SNAPSHOT, headers={"Host": "evil.example"})[0], 403)
        anchor = json.loads(self.live.ledger.anchor_path.read_text(encoding="utf-8"))
        self.live.ledger.anchor_path.write_text(json.dumps({**anchor, "seq_no": True}), encoding="utf-8")
        forged = self.snapshot()
        self.assertEqual((forged["anchor_present"], forged["seq_no"], forged["workspace_drift"]), (False, None, True))


class TestVerifyReleaseSnapshot(_LiveCase):
    def test_post_without_or_with_wrong_csrf_is_refused(self) -> None:
        payload = self.live.expected(self.snapshot())
        self.assertEqual(self.live.verify(payload, csrf=None)[0], 403)
        self.assertEqual(self.live.verify(payload, csrf="wrong-token")[0], 403)
        code, _ = self.live.verify(payload, extra={"Origin": "http://evil.example"})
        self.assertEqual(code, 403)

    def test_clean_snapshot_is_allowed_and_bound_to_the_anchor(self) -> None:
        snap = self.snapshot()
        code, body = self.live.verify(self.live.expected(snap))
        self.assertEqual(code, 200, body)
        self.assertTrue(body["allowed"])
        self.assertEqual(body["verified_merkle_root"], self.live.anchor["merkle_root"])
        self.assertEqual(body["seq_no"], self.live.anchor["seq_no"])
        self.assertEqual(body["workspace_digest"], snap["workspace_digest"])
        code2, body2 = self.live.verify({"expected_seq_no": snap["seq_no"], "expected_merkle_root": snap["merkle_root"]})
        self.assertEqual(code2, 200, body2)

    def assertChanged(self, payload: dict, reason: str) -> dict:  # noqa: N802
        code, body = self.live.verify(payload)
        self.assertEqual(code, 409, body)
        self.assertFalse(body["allowed"])
        self.assertEqual(body["code"], "ARTIFACT_OR_POLICY_CHANGED")
        self.assertIn(reason, body["reasons"])
        return body

    def test_mid_review_edit_of_a_sealed_file_is_rejected_without_self_heal(self) -> None:
        payload = self.live.expected(self.snapshot())
        target = self.live.ws / "src/app.py"
        target.write_text("print('swapped mid-review')\n", encoding="utf-8")
        body = self.assertChanged(payload, "WORKSPACE_DRIFT")
        self.assertIn("RED_FLAG_FILE_MODIFIED:src/app.py", body["drift_alerts"])
        self.assertIn("WORKSPACE_DIGEST_CHANGED", body["reasons"])
        self.assertEqual(target.read_text(encoding="utf-8"), "print('swapped mid-review')\n")
        target.write_text("print('release candidate')\n", encoding="utf-8")
        self.assertEqual(self.live.verify(payload)[0], 200)

    def test_rogue_file_added_mid_review_is_rejected(self) -> None:
        payload = self.live.expected(self.snapshot())
        (self.live.ws / "src/backdoor.py").write_text("x = 1\n", encoding="utf-8")
        body = self.assertChanged(payload, "WORKSPACE_DRIFT")
        self.assertIn("RED_FLAG_ROGUE_FILE:src/backdoor.py", body["drift_alerts"])
        self.assertTrue((self.live.ws / "src/backdoor.py").is_file())

    def test_lease_permitted_edit_is_caught_by_the_workspace_digest(self) -> None:
        self.live.ledger.set_scoped_write_lease(["notes/**"], "phase23-review")
        payload = self.live.expected(self.snapshot())
        (self.live.ws / "notes/review.md").write_text("edited under lease\n", encoding="utf-8")
        self.assertEqual(self.snapshot()["drift_alerts"], [])
        body = self.assertChanged(payload, "WORKSPACE_DIGEST_CHANGED")
        self.assertNotIn("WORKSPACE_DRIFT", body["reasons"])
        bare = {k: v for k, v in self.live.expected(self.snapshot()).items() if k != "expected_workspace_digest"}
        self.assertChanged(bare, "WORKSPACE_DIGEST_REQUIRED_UNDER_ACTIVE_LEASE")

    def test_new_checkpoint_or_wrong_values_are_rejected(self) -> None:
        snap = self.snapshot()
        self.assertChanged({**self.live.expected(snap), "expected_seq_no": snap["seq_no"] + 1}, "SEQ_NO_CHANGED")
        self.assertChanged({**self.live.expected(snap), "expected_merkle_root": "0" * 64}, "MERKLE_ROOT_CHANGED")
        (self.live.ws / "src/app.py").write_text("print('resealed')\n", encoding="utf-8")
        self.live.ledger.create_checkpoint("PHASE23_RESEAL")
        body = self.assertChanged(self.live.expected(snap), "SEQ_NO_CHANGED")
        self.assertIn("MERKLE_ROOT_CHANGED", body["reasons"])
        self.assertEqual(body["live_seq_no"], snap["seq_no"] + 1)

    def test_malformed_expectations_are_refused(self) -> None:
        snap = self.snapshot()
        for bad in (
            {},
            {"expected_seq_no": True, "expected_merkle_root": snap["merkle_root"]},
            {"expected_seq_no": "1", "expected_merkle_root": snap["merkle_root"]},
            {"expected_seq_no": snap["seq_no"], "expected_merkle_root": "Z" * 64},
            {"expected_seq_no": snap["seq_no"], "expected_merkle_root": snap["merkle_root"], "expected_workspace_digest": 7},
        ):
            with self.subTest(payload=bad):
                code, body = self.live.verify(bad)
                self.assertEqual(code, 400, body)
                self.assertFalse(body["allowed"])
                self.assertEqual(body["code"], "INVALID_EXPECTED_SNAPSHOT")


class TestUnsealedWorkspace(_LiveCase):
    seal = False

    def test_missing_anchor_is_reported_and_never_verified(self) -> None:
        snap = self.snapshot()
        self.assertFalse(snap["anchor_present"])
        self.assertIsNone(snap["seq_no"])
        self.assertTrue(snap["workspace_drift"])
        self.assertIn("RED_FLAG_LEDGER_MISSING", snap["drift_alerts"])
        self.assertEqual(snap["sealed_checkpoint_count"], 0)
        code, body = self.live.verify({"expected_seq_no": 1, "expected_merkle_root": "0" * 64})
        self.assertEqual(code, 409, body)
        self.assertIn("WORM_ANCHOR_MISSING", body["reasons"])


class TestOsLayerStaticContracts(unittest.TestCase):
    def test_os_layer_js_has_no_sinks_styles_or_external_urls(self) -> None:
        js = (STATIC / "os_layer.js").read_text(encoding="utf-8")
        for banned in ("inner" + "HTML", "outer" + "HTML", "insertAdjacent" + "HTML", ".style", "document.write", "eval("):
            self.assertNotIn(banned, js)
        self.assertIn("'" + SNAPSHOT + "'", js)
        self.assertIn("'" + VERIFY + "'", js)
        self.assertIn("OFFLINE_SPECIMEN", js)
        self.assertNotIn("https://", js)
        for line in js.splitlines():
            if "http://" in line:
                self.assertIn("(localhost|127\\.0\\.0\\.1)", line)
        for name in ("os_layer.html", "os_layer.css"):
            text = (STATIC / name).read_text(encoding="utf-8")
            self.assertNotIn("https://", text)
            self.assertNotIn("style=", text.lower())
        self.assertNotIn("<style", (STATIC / "os_layer.html").read_text(encoding="utf-8").lower())

    @unittest.skipUnless(Path(NODE).exists(), "node is required")
    def test_os_layer_js_passes_node_check(self) -> None:
        proc = subprocess.run([NODE, "--check", str(STATIC / "os_layer.js")], capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)


DOM_SCENARIOS = r"""
  async liveCeremony() {
    const target = require("path").join(spec.workspace, "src/app.py");
    const original = fs.readFileSync(target, "utf8");
    const realFetch = ctx.fetch;
    const anchorIs = (id, st) => $(id).getAttribute("data-anchor-state") === st;
    await until(() => anchorIs("popover-anchor", "live"), "popover anchor");
    report.popover = [$("popover-anchor-seq").textContent, $("popover-anchor-root").textContent, $("popover-anchor-tickets").textContent];
    const ceremony = async (label, anchorState, mutate) => {
      $("authorize-release").click();
      await until(() => /^Confirm code:\s*\d+/.test($("confirmation-label").textContent), label + " mint");
      await until(() => anchorIs("ceremony-anchor", anchorState), label + " anchor");
      report[label + "Seq"] = $("ceremony-anchor-seq").textContent;
      const code = ($("confirmation-label").textContent.match(/Confirm code:\s*(\d+)/) || [0, "42"])[1];
      $("simulate-passkey").click();
      if (mutate) fs.writeFileSync(target, "print('swapped mid-review')\n");
      document.querySelectorAll("#watch-card [data-number]").find((b) => b.getAttribute("data-number") === code).click();
    };
    const rejected = async (label, text) => {
      await until(() => $("ceremony-message").textContent.includes(text), label + " rejection");
      report[label] = [$("ceremony-message").textContent, $("receipt-view").getAttribute("hidden") !== null, $("island-gate-pill").textContent];
      $("close-ceremony").click();
      document.querySelector('[data-adversary="reset"]').click();
      await until(() => $("island-gate-pill").textContent === "ready_for_review", label + " reset");
    };
    ctx.fetch = (u, o) => (String(u).includes("/api/os-layer/snapshot") ? Promise.reject(new Error("dropped"))
      : (String(u).includes("/api/challenge?") ? wait(800).then(() => realFetch(u, o)) : realFetch(u, o)));
    $("authorize-release").click();
    await until(() => anchorIs("ceremony-anchor", "offline"), "unverified anchor");
    report.unverifiedSeq = $("ceremony-anchor-seq").textContent;
    $("simulate-passkey").click();
    document.querySelectorAll("#watch-card [data-number]").find((b) => b.getAttribute("data-number") === "42").click();
    report.mintPendingAtConfirm = $("ceremony-ticket").textContent.startsWith("Minting");
    await rejected("unverified", "LIVE_ANCHOR_UNVERIFIED");
    ctx.fetch = realFetch;
    await ceremony("drift", "live", true);
    await rejected("drift", "ARTIFACT_OR_POLICY_CHANGED");
    fs.writeFileSync(target, original);
    const anchorFile = require("path").join(spec.workspace, ".nomos42_data/anchors/fim_anchor.json");
    const anchorBytes = fs.readFileSync(anchorFile);
    fs.unlinkSync(anchorFile);
    await ceremony("removed", "no-anchor", false);
    await rejected("removed", "ARTIFACT_OR_POLICY_CHANGED");
    fs.writeFileSync(anchorFile, anchorBytes);
    await ceremony("clean", "live", false);
    await until(() => $("receipt-view").getAttribute("hidden") === null, "receipt issued");
    report.receipt = JSON.parse($("receipt-json").textContent);
  },
  async offlineCeremony() {
    await until(() => $("popover-anchor").getAttribute("data-anchor-state") === "offline", "offline popover");
    report.popoverSeq = $("popover-anchor-seq").textContent;
    $("authorize-release").click();
    await until(() => $("confirmation-label").textContent.includes("Offline rehearsal"), "offline mint");
    await until(() => $("ceremony-anchor").getAttribute("data-anchor-state") === "offline", "offline anchor");
    $("simulate-passkey").click();
    document.querySelectorAll("#watch-card [data-number]").find((b) => b.getAttribute("data-number") === "42").click();
    await until(() => $("receipt-view").getAttribute("hidden") === null, "offline receipt");
    report.receipt = JSON.parse($("receipt-json").textContent);
  },
"""


def _run_dom(case: unittest.TestCase, scenario: str, base: str, workspace: str = "") -> dict:
    harness = NODE_HARNESS.replace("const scenarios = {", "const scenarios = {" + DOM_SCENARIOS, 1)
    case.assertIn(scenario, harness)
    spec = {"scenario": scenario, "path": "/os-layer", "base": base, "workspace": workspace,
            "tree": _page_tree(STATIC / "os_layer.html"), "scripts": [str(STATIC / "sensor_sdk.js"), str(STATIC / "os_layer.js")]}
    proc = subprocess.run([NODE, "-e", harness], input=json.dumps(spec), capture_output=True, text=True, encoding="utf-8", timeout=120, check=False)
    case.assertEqual(proc.returncode, 0, proc.stderr[-1500:])
    report = json.loads(proc.stdout)
    case.assertEqual(report["errors"], [], report)
    return report


@unittest.skipUnless(Path(NODE).exists(), "node is required")
class TestLiveCeremonyDom(_LiveCase):
    def test_dropped_snapshot_and_mid_review_edit_block_receipt_and_clean_run_binds_anchor(self) -> None:
        self.assertTrue(self.live.ledger.spool_stepup_ticket(HOSTILE_SUMMARY, "cd" * 32, "PUBLISH_RELEASE").startswith("TKT-"))
        r = _run_dom(self, "liveCeremony", self.live.base, str(self.live.ws))
        seq, root = "#" + str(self.live.anchor["seq_no"]), self.live.anchor["merkle_root"]
        self.assertEqual(r["popover"], [seq, root[:16] + "\u2026", "1 pending"])
        self.assertEqual((r["unverifiedSeq"], r["mintPendingAtConfirm"]), ("Offline specimen #0", True))
        self.assertEqual(r["unverified"][1:], [True, "blocked"])
        self.assertEqual(r["driftSeq"], seq)
        self.assertIn("ARTIFACT_OR_POLICY_CHANGED", r["drift"][0])
        self.assertEqual(r["drift"][1:], [True, "blocked"])
        self.assertEqual((r["removedSeq"], r["removed"][1:]), ("No WORM anchor", [True, "blocked"]))
        self.assertEqual(r["cleanSeq"], seq)
        worm = r["receipt"]["wormAnchor"]
        self.assertEqual((worm["status"], worm["seqNo"], worm["verifiedMerkleRoot"]), ("LIVE_WORM_VERIFIED", self.live.anchor["seq_no"], root))
        self.assertEqual(r["receipt"]["verification"]["conformity"], "NOT_CLAIMED")


@unittest.skipUnless(Path(NODE).exists(), "node is required")
class TestOfflineCeremonyDom(unittest.TestCase):
    def test_unreachable_server_falls_back_to_the_deterministic_offline_specimen(self) -> None:
        r = _run_dom(self, "offlineCeremony", f"http://localhost:{_free_port()}")
        self.assertEqual(r["popoverSeq"], "Offline specimen #0")
        self.assertEqual(r["receipt"]["wormAnchor"], {"status": "OFFLINE_SPECIMEN", "seqNo": 0, "verifiedMerkleRoot": None})
        self.assertEqual(r["receipt"]["challengeTicket"], "LOCAL_REHEARSAL")


if __name__ == "__main__":
    unittest.main()
