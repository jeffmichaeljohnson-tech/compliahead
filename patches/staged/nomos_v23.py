#!/opt/homebrew/bin/python3 -I
"""
CompliAhead (`./nomos`) Unified Socketless Multi-Platform Governance & Compliance CLI (`v23.0.0`).
Wires Stage 1-3 `core` + Phases 3.5-8 (`bootstrap`, `questionnaire`, `publish-check`,
`verify-human`, `shield`, `shadow`, `trademark`, `legal-sync`, `cloud`, `arena-live`, `readiness`).
Hardens `approve`, `init` reseals, `status --seal`, `lease grant/clear`, and `scan`/`intake` symlink rejection (`[F-09]`).
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
import sys
import time
from pathlib import Path

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)
os.umask(0o077)

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine import (  # noqa: E402
    ScanContext,
    scan_external_agent_handoff_json,
    verify_bidirectional_cross_vendor_impartiality,
)
from engine.arena_runner import ArenaRunner  # noqa: E402
from engine.crucible_self_improver import CrucibleSelfImprover  # noqa: E402
from engine.exporters import EvidenceExporter  # noqa: E402
from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
from engine.policy_gate import CONFORMITY_BANNERS, PolicyGate, run_cli_profile_transition  # noqa: E402
from engine.ui.localhost_approval_server import run_localhost_portal  # noqa: E402


def _sr():  # lazy: `engine/stepup_review.py` is not part of the phase-8 staged wiring bundle
    return importlib.import_module("engine.stepup_review")


def _ledger() -> PersistentWormLedgerFIM:
    """Attach the external P-256 signer only when `fim_authority_pub.json` is enrolled (`CLAUDE-AUD-03c`)."""
    ledger = PersistentWormLedgerFIM(ROOT)
    if ledger.authority_pub is not None:
        ledger.authority_signer = importlib.import_module("bootstrap.authority_signer").lazy_cli_signer(ROOT, ledger.authority_pub)
    return ledger


def _pin_alerts(ledger: PersistentWormLedgerFIM) -> list[str]:
    if not (os.environ.get("NOMOS42_AUTHORITY_PRIVKEY_PATH", "").strip() or os.environ.get("NOMOS42_AUTHORITY_KEYCHAIN") == "1"):
        return []
    return importlib.import_module("bootstrap.authority_signer").check_authority_pin(ROOT, ledger.authority_pub)


def cmd_init(args: argparse.Namespace) -> int:
    ledger = _ledger()
    PolicyGate(ROOT, ledger).load_and_verify_charter()
    if _sr().has_existing_checkpoint_seal(ledger):
        diff_sha = hashlib.sha256(f"cli:init|{args.event}".encode("utf-8")).hexdigest()
        try:
            _sr().authorize_cli_governance_action(ledger, f"CLI init reseal ({args.event})", diff_sha, "reseal-ledger", getattr(args, "ticket", ""))
        except PermissionError as exc:
            sys.stderr.write(f"{exc}\n")
            return 2
    anchor = ledger.create_checkpoint(event_type=args.event)
    print(json.dumps({"status": "SEALED", "anchor": anchor}, indent=2, sort_keys=True))
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    ledger = _ledger()
    gate = PolicyGate(ROOT, ledger)
    prof = gate.get_active_profile()
    if args.seal:
        diff_sha = hashlib.sha256(f"cli:status:seal|{args.seal}".encode("utf-8")).hexdigest()
        try:
            _sr().authorize_cli_governance_action(ledger, f"CLI status --seal ({args.seal})", diff_sha, "reseal-ledger", getattr(args, "ticket", ""))
        except PermissionError as exc:
            sys.stderr.write(f"{exc}\n")
            return 2
        anchor = ledger.create_checkpoint(event_type=args.seal)
        print(json.dumps({"status": "CHECKPOINT_SEALED", "profile": prof, "conformity": CONFORMITY_BANNERS[prof], "anchor": anchor}, indent=2, sort_keys=True))
        return 0
    alerts = ledger.verify_and_self_heal(auto_restore=args.heal, fast_path=False)
    alerts += [a for a in _pin_alerts(ledger) if a not in alerts]
    anchor_info = json.loads(ledger.anchor_path.read_text(encoding="utf-8")) if ledger.anchor_path.exists() else {}
    out = {
        "status": "CLEAN" if not alerts else ("HEALED" if args.heal else "DRIFT_DETECTED"),
        "profile": prof,
        "conformity": CONFORMITY_BANNERS[prof],
        "seq_no": anchor_info.get("seq_no"),
        "merkle_root": anchor_info.get("merkle_root"),
        "active_write_lease": ledger.get_active_lease_globs(),
        "pending_stepup_tickets": len(ledger.list_pending_tickets()),
        "alerts": alerts,
    }
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if (not alerts or args.heal) else 1


def cmd_scan(args: argparse.Namespace) -> int:
    gate = PolicyGate(ROOT, PersistentWormLedgerFIM(ROOT))
    target, text = args.path or "", args.text or ""
    if target and not text:
        tp = Path(target)
        if tp.is_symlink() or not tp.is_file():
            print(json.dumps({"allowed": False, "error": f"SCAN_TARGET_INVALID_OR_MISSING:{target}", "findings": []}, indent=2, sort_keys=True))
            return 2
        text = tp.read_text(encoding="utf-8", errors="replace")
    dec = gate.evaluate_context(ScanContext(action_type="CLI_AUDIT", tool_name="nomos_scan", target_path=target, content_text=text))
    print(json.dumps({"allowed": dec.allowed, "requires_stepup": dec.requires_stepup, "profile": dec.profile, "conformity": dec.conformity_banner, "findings": [f.__dict__ for f in dec.findings]}, indent=2, sort_keys=True))
    return 0 if dec.allowed else 2


def _close_ticket_at_tty(args: argparse.Namespace, verb: str) -> int:
    ledger, tty_visible_text = _ledger(), _sr().tty_visible_text
    tickets = {t["ticket_id"]: t for t in ledger.list_pending_tickets()}
    if args.ticket_id not in tickets:
        sys.stderr.write(f"Ticket not pending: {tty_visible_text(args.ticket_id)}\n")
        return 1
    t = {k: tty_visible_text(v) for k, v in tickets[args.ticket_id].items()}
    print(f"Step-Up Ticket: {t['ticket_id']}\nAction: {t['action_summary']}\nDiff SHA-256: {t['diff_sha256']}\nSemantic Target: {t['semantic_target']}")
    t0 = time.monotonic_ns()
    with open("/dev/tty", "r", encoding="utf-8") as tty_in:
        sys.stdout.write(f"Review above >= 1.5s, then type Semantic Target at physical TTY to {'confirm' if verb == 'APPROVE' else 'reject'}: ")
        sys.stdout.flush()
        typed = tty_in.readline().strip()
    dwell_ms = (time.monotonic_ns() - t0) / 1_000_000.0
    close = ledger.approve_stepup_ticket if verb == "APPROVE" else ledger.reject_stepup_ticket
    sig = close(args.ticket_id, typed, dwell_ms)
    print(json.dumps({"status": "APPROVED" if verb == "APPROVE" else "REJECTED", "ticket_id": args.ticket_id, "dwell_ms": round(dwell_ms, 1), "sig": sig}, indent=2))
    return 0


def cmd_approve(args: argparse.Namespace) -> int:
    return _close_ticket_at_tty(args, "APPROVE")


def cmd_reject(args: argparse.Namespace) -> int:
    return _close_ticket_at_tty(args, "REJECT")


def cmd_ui(args: argparse.Namespace) -> int:
    if getattr(args, "legacy_stepup", False):
        return run_localhost_portal(args.port, ROOT) or 0
    mod = importlib.import_module("apps.command_center.server")
    cli_argv = ["--host", getattr(args, "host", "127.0.0.1"), "--port", str(args.port)]
    if getattr(args, "open_browser", False):
        cli_argv.append("--open-browser")
    if getattr(args, "once_json", False):
        cli_argv.append("--once-json")
    return mod.cli_launch_command_center(cli_argv) or 0


def cmd_mcp_http(args: argparse.Namespace) -> int:
    mod = importlib.import_module("platforms.agent_ecosystems.remote_mcp_apps_server")
    cli_argv = ["--host", args.host, "--port", str(args.port)]
    if getattr(args, "allow_remote", False):
        cli_argv.append("--allow-remote")
    return mod.cli_launch_remote_mcp_server(cli_argv) or 0


def cmd_profile(args: argparse.Namespace) -> int:
    gate = PolicyGate(ROOT, _ledger())
    if not args.target:
        prof = gate.get_active_profile()
        print(json.dumps({"profile": prof, "conformity": CONFORMITY_BANNERS[prof]}, indent=2))
        return 0
    code, out = run_cli_profile_transition(gate, args.target, args.ticket or "")
    (sys.stdout if code == 0 else sys.stderr).write(out + "\n")
    return code


def cmd_lease(args: argparse.Namespace) -> int:
    ledger = _ledger()
    if args.action == "grant":
        norm_globs = sorted(set(args.globs))
        diff_sha = hashlib.sha256(f"cli:lease:grant|{args.label}|{','.join(norm_globs)}|{args.ttl}".encode("utf-8")).hexdigest()
        try:
            _sr().authorize_cli_governance_action(ledger, f"CLI lease grant ({args.label}: {norm_globs})", diff_sha, "grant-write-lease", getattr(args, "ticket", ""))
        except PermissionError as exc:
            sys.stderr.write(f"{exc}\n")
            return 2
        print(json.dumps(ledger.set_scoped_write_lease(args.globs, label=args.label, ttl_seconds=args.ttl), indent=2, sort_keys=True))
    elif args.action == "clear":
        diff_sha = hashlib.sha256(b"cli:lease:clear").hexdigest()
        try:
            _sr().authorize_cli_governance_action(ledger, "CLI lease clear", diff_sha, "clear-write-lease", getattr(args, "ticket", ""))
        except PermissionError as exc:
            sys.stderr.write(f"{exc}\n")
            return 2
        ledger.clear_scoped_write_lease()
        print(json.dumps({"status": "LEASE_CLEARED"}, indent=2))
    else:
        print(json.dumps({"active_write_lease": ledger.get_active_lease_globs()}, indent=2))
    return 0


def cmd_intake(args: argparse.Namespace) -> int:
    fp = Path(args.file)
    if fp.is_symlink() or not fp.is_file():
        sys.stderr.write(f"Invalid or symlinked intake file: {args.file}\n")
        return 2
    parsed = scan_external_agent_handoff_json(fp.read_text(encoding="utf-8"))
    att = parsed.get("iso_42006_cross_vendor_attestation", {})
    verify_bidirectional_cross_vendor_impartiality(
        str(att.get("artifact_group", "nomos-core")),
        str(att.get("author_vendor_model", "")),
        str(att.get("auditor_vendor_model", "")),
    )
    print(json.dumps({"status": "VERIFIED_CLEAN_INTAKE", "findings_count": len(parsed.get("findings", []))}, indent=2))
    return 0


def cmd_readiness(_: argparse.Namespace) -> int:
    rep = importlib.import_module("readiness.verifier").ReadinessOracle(ROOT).verify_all()
    print(json.dumps(rep, indent=2, sort_keys=True))
    return 0 if rep.get("all_verified") else 1


def cmd_arena_live(_: argparse.Namespace) -> int:
    rep = importlib.import_module("arena.live_arena_runner").LiveGladiatorialArenaRunner(ROOT).run_live_gladiatorial_benchmarks()
    print(json.dumps(rep, indent=2, sort_keys=True))
    return 0 if rep.get("status") == "PASS" else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="nomos", description="CompliAhead v23.0 Multi-Platform Sovereign AI Governance CLI")
    sub = p.add_subparsers(dest="cmd", required=True)
    s_init = sub.add_parser("init")
    s_init.add_argument("--event", default="CLI_CHECKPOINT")
    s_init.add_argument("--ticket", default="")
    s_init.set_defaults(func=cmd_init)
    s_st = sub.add_parser("status")
    s_st.add_argument("--heal", action="store_true")
    s_st.add_argument("--seal", default="")
    s_st.add_argument("--ticket", default="")
    s_st.set_defaults(func=cmd_status)
    s_sc = sub.add_parser("scan")
    s_sc.add_argument("path", nargs="?", default="")
    s_sc.add_argument("--text", default="")
    s_sc.set_defaults(func=cmd_scan)
    s_ap = sub.add_parser("approve")
    s_ap.add_argument("ticket_id")
    s_ap.set_defaults(func=cmd_approve)
    s_rj = sub.add_parser("reject")
    s_rj.add_argument("ticket_id")
    s_rj.set_defaults(func=cmd_reject)
    for ui_alias in ("ui", "studio"):
        s_ui = sub.add_parser(ui_alias)
        s_ui.add_argument("--host", default="127.0.0.1")
        s_ui.add_argument("--port", type=int, default=8430)
        s_ui.add_argument("--open-browser", action="store_true")
        s_ui.add_argument("--once-json", action="store_true")
        s_ui.add_argument("--legacy-stepup", action="store_true")
        s_ui.set_defaults(func=cmd_ui)
    s_mcp = sub.add_parser("mcp-http")
    s_mcp.add_argument("--host", default="127.0.0.1")
    s_mcp.add_argument("--port", type=int, default=8431)
    s_mcp.add_argument("--allow-remote", action="store_true")
    s_mcp.set_defaults(func=cmd_mcp_http)
    s_pr = sub.add_parser("profile")
    s_pr.add_argument("target", nargs="?", default="")
    s_pr.add_argument("--ticket", default="")
    s_pr.set_defaults(func=cmd_profile)
    s_ls = sub.add_parser("lease")
    s_ls.add_argument("action", choices=("grant", "clear", "show"))
    s_ls.add_argument("--globs", nargs="*", default=[])
    s_ls.add_argument("--label", default="external_lane")
    s_ls.add_argument("--ttl", type=int, default=7200)
    s_ls.add_argument("--ticket", default="")
    s_ls.set_defaults(func=cmd_lease)
    s_ea = sub.add_parser("enroll-authority")
    s_ea.add_argument("--store", choices=("external", "keychain"), default="")
    s_ea.add_argument("--ticket", default="")
    s_ea.set_defaults(func=lambda a: importlib.import_module("bootstrap.authority_signer").cli_enroll_authority(ROOT, a.store, a.ticket))
    s_ex = sub.add_parser("export")
    s_ex.add_argument("--format", default="oscal")
    s_ex.set_defaults(func=lambda a: (print(json.dumps(EvidenceExporter(ROOT).export_artifact(a.format), indent=2, sort_keys=True)) or 0))
    sub.add_parser("arena").set_defaults(func=lambda _: (print(json.dumps(ArenaRunner(ROOT).run_arena_verification(), indent=2, sort_keys=True)) or 0))
    sub.add_parser("arena-live").set_defaults(func=cmd_arena_live)
    sub.add_parser("readiness").set_defaults(func=cmd_readiness)
    s_cr = sub.add_parser("crucible")
    s_cr.add_argument("--simulations", type=int, default=500)
    s_cr.add_argument("--self-improve", action="store_true")
    s_cr.set_defaults(func=lambda a: (print(json.dumps(CrucibleSelfImprover(ROOT).run_simulations(a.simulations, self_improve=a.self_improve), indent=2, sort_keys=True)) or 0))
    s_in = sub.add_parser("intake")
    s_in.add_argument("file")
    s_in.set_defaults(func=cmd_intake)
    s_boot = sub.add_parser("bootstrap")
    s_boot.add_argument("target_dir", nargs="?", default=".")
    s_boot.add_argument("--profile", default="shield")
    s_boot.set_defaults(func=lambda a: importlib.import_module("bootstrap.project_installer").cli_bootstrap_project(a.target_dir, a.profile))
    sub.add_parser("questionnaire").set_defaults(func=lambda _: importlib.import_module("bootstrap.questionnaire_wizard").cli_run_questionnaire())
    s_pub = sub.add_parser("publish-check")
    s_pub.add_argument("--workspace", default=".")
    s_pub.add_argument("--command", default="")
    s_pub.set_defaults(func=lambda a: importlib.import_module("bootstrap.publish_gate").cli_check_publish(a.workspace, a.command))
    s_vh = sub.add_parser("verify-human")
    s_vh.add_argument("--port", type=int, default=8421)
    s_vh.set_defaults(func=lambda a: importlib.import_module("apps.verification.portal_server").cli_launch_multimodal_portal(a.port))
    s_sh = sub.add_parser("shield")
    s_sh.add_argument("target_dir", nargs="?", default=".")
    s_sh.set_defaults(func=lambda a: importlib.import_module("shields.solopreneur_smb_shield").cli_run_shields(a.target_dir))
    s_om = sub.add_parser("shadow")
    s_om.add_argument("target_dir", nargs="?", default=".")
    s_om.set_defaults(func=lambda a: importlib.import_module("shields.shadow_daemon").cli_scan_once(a.target_dir))
    s_tm = sub.add_parser("trademark")
    s_tm.add_argument("candidate_name")
    s_tm.set_defaults(func=lambda a: importlib.import_module("shields.ip_trademark_engine").cli_check_trademark(a.candidate_name))
    s_lg = sub.add_parser("legal-sync")
    s_lg.add_argument("target_dir", nargs="?", default=".")
    s_lg.set_defaults(func=lambda a: importlib.import_module("shields.legal_policy_sync_gate").cli_check_legal_sync(a.target_dir))
    return p


if __name__ == "__main__":
    _parsed = build_parser().parse_args()
    raise SystemExit(_parsed.func(_parsed))
