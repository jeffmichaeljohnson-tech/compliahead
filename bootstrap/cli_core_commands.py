"""
CompliAhead Core CLI Subcommand Implementations (`bootstrap/cli_core_commands.py`).
Extracted from `bootstrap/cli_main.py` so both modules maintain generous LOC headroom below 380 LOC.
"""

from __future__ import annotations

import argparse, hashlib, importlib, json, sys, time  # noqa: E401
from pathlib import Path

from bootstrap.authority_signer import check_authority_pin, lazy_cli_signer
from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors
from engine import ScanContext, scan_external_agent_handoff_json, verify_bidirectional_cross_vendor_impartiality
from engine.exporters import EvidenceExporter
from engine.integrity_ledger import PersistentWormLedgerFIM
from engine.policy_gate import CONFORMITY_BANNERS, PolicyGate, run_cli_profile_transition
from engine.stepup_review import authorize_cli_governance_action, has_existing_checkpoint_seal, tty_visible_text

inferred_anger_or_yelling: bool = False


def _ws() -> Path:
    return importlib.import_module("bootstrap.cli_main").resolve_cli_workspace_root()


def _ledger(ws: Path) -> PersistentWormLedgerFIM:
    from bootstrap.local_metadata import exclude_local_metadata
    exclude_local_metadata(ws)
    ledger = PersistentWormLedgerFIM(ws)
    if ledger.authority_pub is not None:
        ledger.authority_signer = lazy_cli_signer(ws, ledger.authority_pub)
    return ledger


def _authorize_or_err(ledger: PersistentWormLedgerFIM, summary: str, diff_sha: str, target: str, args: argparse.Namespace) -> bool:
    """Authorize a consequential CLI governance action, printing any refusal to stderr."""
    try:
        authorize_cli_governance_action(ledger, summary, diff_sha, target, getattr(args, "ticket", ""))
        return True
    except PermissionError as exc:
        sys.stderr.write(f"{exc}\n")
        return False


def _dump(payload: object) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def _load_anchor_info(anchor_path: Path, alerts: list[str]) -> dict[str, object]:
    if not anchor_path.exists():
        return {}
    try:
        if isinstance(loaded := json.loads(anchor_path.read_text(encoding="utf-8")), dict):
            return loaded
    except (OSError, ValueError):
        pass
    if "RED_FLAG_ANCHOR_TAMPERED" not in alerts:
        alerts.append("RED_FLAG_ANCHOR_TAMPERED")
    return {}


def cmd_init(args: argparse.Namespace) -> int:
    ws = _ws()
    ledger = _ledger(ws)
    PolicyGate(ws, ledger).load_and_verify_charter()
    if has_existing_checkpoint_seal(ledger) and not _authorize_or_err(
        ledger, f"CLI init reseal ({args.event})", hashlib.sha256(f"cli:init|{args.event}".encode()).hexdigest(), "reseal-ledger", args
    ):
        return 2
    _dump({"status": "SEALED", "anchor": ledger.create_checkpoint(event_type=args.event)})
    return 0


def uninitialized_status(ws: Path) -> dict[str, object] | None:
    """The `status` report for a workspace with neither a charter nor a WORM ledger, else `None`. Creates nothing."""
    if (ws / "governance" / "AIMS_AND_GDPR_CHARTER.json").is_file() or (ws / ".nomos42_data" / "worm_ledger.sqlite3").is_file():
        return None
    return {"active_write_lease": [], "alerts": ["WORKSPACE_NOT_BOOTSTRAPPED"], "conformity": CONFORMITY_BANNERS["shield"], "merkle_root": None,
            "pending_stepup_tickets": 0, "profile": "shield", "seq_no": None, "status": "UNINITIALIZED"}


def cmd_status(args: argparse.Namespace) -> int:
    ws = _ws()
    if args.seal and args.heal:
        sys.stderr.write("Cannot combine --seal and --heal in one command.\n")
        return 2
    if not args.seal and (fresh := uninitialized_status(ws)) is not None:  # no ledger is opened, so no `.nomos42_data` appears
        _dump(fresh)
        return 1
    ledger = _ledger(ws)
    gate = PolicyGate(ws, ledger)
    if args.seal:
        try:
            prof = gate.get_active_profile()
        except (PermissionError, ValueError) as exc:
            sys.stderr.write(f"{exc}\n")
            return 2
        if pin_alerts := check_authority_pin(ws, ledger.authority_pub):
            sys.stderr.write(f"Refusing to seal with authority-pin alerts: {pin_alerts}\n")
            return 2
        diff_sha = hashlib.sha256(f"cli:status:seal|{args.seal}".encode("utf-8")).hexdigest()
        if not _authorize_or_err(ledger, f"CLI status --seal ({args.seal})", diff_sha, "reseal-ledger", args):
            return 2
        _dump({"status": "CHECKPOINT_SEALED", "profile": prof, "conformity": CONFORMITY_BANNERS[prof], "anchor": ledger.create_checkpoint(event_type=args.seal)})
        return 0
    alerts = ledger.verify_and_self_heal(auto_restore=args.heal, fast_path=False)
    remaining = ledger.verify_and_self_heal(auto_restore=False, fast_path=False) if (args.heal and alerts) else alerts
    alerts += [a for a in check_authority_pin(ws, ledger.authority_pub) if a not in alerts]
    try:
        prof = gate.get_active_profile()
    except (PermissionError, ValueError) as exc:
        err_alert = f"CHARTER_VERIFICATION_FAILED:{exc}"
        alerts.append(err_alert) if err_alert not in alerts else None
        remaining, prof = list(alerts), "shield"
    anchor_info = _load_anchor_info(ledger.anchor_path, alerts)
    healed = bool(args.heal and alerts and not remaining and not check_authority_pin(ws, ledger.authority_pub) and "RED_FLAG_ANCHOR_TAMPERED" not in alerts)
    _dump({
        "status": "CLEAN" if not alerts else ("HEALED" if healed else "DRIFT_DETECTED"), "profile": prof,
        "conformity": CONFORMITY_BANNERS[prof], "seq_no": anchor_info.get("seq_no"), "merkle_root": anchor_info.get("merkle_root"),
        "active_write_lease": ledger.get_active_lease_globs(), "pending_stepup_tickets": len(ledger.list_pending_tickets()), "alerts": alerts,
    })
    return 0 if (not alerts or healed) else 1


def cmd_scan(args: argparse.Namespace) -> int:
    ws, target, text = _ws(), args.path or "", args.text or ""
    if target:
        tp = Path(target)
        try:
            verify_no_symlink_ancestors(tp)
        except PermissionError:
            _dump({"allowed": False, "error": f"SCAN_TARGET_SYMLINK_FORBIDDEN:{target}", "findings": []})
            return 2
        if not text:
            if not tp.is_file():
                _dump({"allowed": False, "error": f"SCAN_TARGET_INVALID_OR_MISSING:{target}", "findings": []})
                return 2
            text = tp.read_text(encoding="utf-8", errors="replace")
    try:
        dec = PolicyGate(ws, _ledger(ws)).evaluate_context(ScanContext(action_type="CLI_AUDIT", tool_name="compliahead_scan", target_path=target, content_text=text, governance_profile="" if (ws / "governance" / "AIMS_AND_GDPR_CHARTER.json").exists() or (ws / "governance" / "AIMS_AND_GDPR_CHARTER.json").is_symlink() else "shield"))
    except (PermissionError, ValueError) as exc:
        _dump({"allowed": False, "error": f"CHARTER_VERIFICATION_FAILED:{exc}", "findings": []})
        return 2
    _dump({"allowed": dec.allowed, "requires_stepup": dec.requires_stepup, "profile": dec.profile, "conformity": dec.conformity_banner, "findings": [f.__dict__ for f in dec.findings]})
    return 0 if dec.allowed else 2


def _tty_input_device() -> str:
    """Owner console input device: `CONIN$` on Windows, `/dev/tty` elsewhere."""
    return "CONIN$" if sys.platform == "win32" else "/dev/tty"


def cmd_approve_or_reject(args: argparse.Namespace, verb: str = "APPROVE") -> int:
    """Shared approve/reject review: owner-console (`/dev/tty`, `CONIN$` on win32) typed target + dwell; every ticket field is TTY-escaped."""
    ledger = _ledger(_ws())
    tickets = {t["ticket_id"]: t for t in ledger.list_pending_tickets()}
    if args.ticket_id not in tickets:
        sys.stderr.write(f"Ticket not pending: {tty_visible_text(args.ticket_id)}\n")
        return 1
    t = {k: tty_visible_text(v) for k, v in tickets[args.ticket_id].items()}
    print(f"Step-Up Ticket: {t['ticket_id']}\nAction: {t['action_summary']}\nDiff SHA-256: {t['diff_sha256']}\nSemantic Target: {t['semantic_target']}")
    t0 = time.monotonic_ns()
    try:
        with open(_tty_input_device(), "r", encoding="utf-8") as tty_in:
            sys.stdout.write(f"Review above >= 1.5s, then type Semantic Target at physical TTY to {'confirm' if verb == 'APPROVE' else 'reject'}: ")
            sys.stdout.flush()
            typed = tty_in.readline().strip()
    except OSError as exc:
        sys.stderr.write(f"Physical TTY required for step-up review: {exc}\n")
        return 1
    dwell_ms = (time.monotonic_ns() - t0) / 1_000_000.0
    close = ledger.approve_stepup_ticket if verb == "APPROVE" else ledger.reject_stepup_ticket
    sig = close(args.ticket_id, typed, dwell_ms)
    print(json.dumps({"status": "APPROVED" if verb == "APPROVE" else "REJECTED", "ticket_id": args.ticket_id, "dwell_ms": round(dwell_ms, 1), "sig": sig}, indent=2))
    return 0


def cmd_approve(args: argparse.Namespace) -> int:
    return cmd_approve_or_reject(args, "APPROVE")


def cmd_reject(args: argparse.Namespace) -> int:
    return cmd_approve_or_reject(args, "REJECT")


def cmd_profile(args: argparse.Namespace) -> int:
    ws = _ws()
    gate = PolicyGate(ws, _ledger(ws))
    if not args.target:
        prof = gate.get_active_profile()
        print(json.dumps({"profile": prof, "conformity": CONFORMITY_BANNERS[prof]}, indent=2))
        return 0
    code, out = run_cli_profile_transition(gate, args.target, args.ticket or "")
    (sys.stdout if code == 0 else sys.stderr).write(out + "\n")
    return code


def cmd_export(args: argparse.Namespace) -> int:
    if args.format in ("oscal-1.1.2", "spdx-3.0.1"):
        from bootstrap.schema_valid_exporters import export_oscal_1_1_2, export_spdx_3_0_1

        doc = export_oscal_1_1_2(_ws()) if args.format == "oscal-1.1.2" else export_spdx_3_0_1(_ws())
        print(json.dumps(doc, indent=2, sort_keys=True))
        return 0
    print(json.dumps(EvidenceExporter(_ws()).export_artifact(args.format), indent=2, sort_keys=True))
    return 0


def cmd_lease(args: argparse.Namespace) -> int:
    ledger = _ledger(_ws())
    if args.action == "grant":
        norm_globs = sorted(set(args.globs))
        diff_sha = hashlib.sha256(f"cli:lease:grant|{args.label}|{','.join(norm_globs)}|{args.ttl}".encode("utf-8")).hexdigest()
        if not _authorize_or_err(ledger, f"CLI lease grant ({args.label}: {norm_globs})", diff_sha, "grant-write-lease", args):
            return 2
        print(json.dumps(ledger.set_scoped_write_lease(args.globs, label=args.label, ttl_seconds=args.ttl), indent=2, sort_keys=True))
    elif args.action == "clear":
        if not _authorize_or_err(ledger, "CLI lease clear", hashlib.sha256(b"cli:lease:clear").hexdigest(), "clear-write-lease", args):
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
        str(att.get("artifact_group", "compliahead-core")),
        str(att.get("author_vendor_model", "")),
        str(att.get("auditor_vendor_model", "")),
    )
    print(json.dumps({"status": "VERIFIED_CLEAN_INTAKE", "findings_count": len(parsed.get("findings", []))}, indent=2))
    return 0
