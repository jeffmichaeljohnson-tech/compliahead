#!/usr/bin/env python3
"""
CompliAhead Phase 4 Unfailing Multi-Vector Publishing Blocker & 7-Gate Readiness Verifier.

Intercepts Git pushes, GitHub releases, Vercel/Netlify/Wrangler deploys, npm/PyPI/Cargo
publishes, Supabase pushes, Docker pushes, and social media CLI uploads until all 7
deterministic compliance gates pass on the target repository.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import shlex
import sys
from pathlib import Path
from typing import Any

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

NOMOS_ROOT = Path(__file__).resolve().parents[1]
if str(NOMOS_ROOT) not in sys.path:
    sys.path.insert(0, str(NOMOS_ROOT))

from bootstrap.brand_loader import resolve_workspace_data_dir  # noqa: E402
from bootstrap.compliance_modes import (  # noqa: E402
    build_educational_guidance,
    is_shield_floor_reason,
    COMPLIANCE_MODE_RANKS, normalize_compliance_mode, workspace_selection,
)
from bootstrap.release_decision import scope_reason  # noqa: E402
from bootstrap.policy_review import review_reason  # noqa: E402
from bootstrap.publish_command_detector import (  # noqa: E402
    FORBIDDEN_COMMERCIAL_LICENSES,
    PUBLISHING_COMMAND_PATTERNS,
    PublishReadinessContract,
    compute_project_tree_sha256,
    detect_publishing_command,
)
from bootstrap.publish_gate_evidence import (  # noqa: E402
    _check_oss_gate, _is_regular_non_symlink, _scan_forbidden_licenses, _verify_charter_structure,
)
from bootstrap.gate2_fim_scope import evaluate_gate2_fim  # noqa: E402
from bootstrap.questionnaire_wizard import verify_human_ai_covenant  # noqa: E402
from bootstrap.repo_recon import scan_target_project  # noqa: E402
from engine.integrity_ledger import PersistentWormLedgerFIM, derive_fim_hmac_key  # noqa: E402

inferred_anger_or_yelling: bool = False

def _resolve_active_data_dir(root: Path) -> Path:
    resolved = resolve_workspace_data_dir(root, prefer_legacy_if_present=True)
    if resolved.is_dir():
        return resolved
    return root / ".nomos42_data"


def evaluate_project_publish_readiness_typed(
    project_root: Path, command_line: str = "", *, tier_override: str | None = None, destination: str = "", media_selection=None
) -> PublishReadinessContract:
    """Evaluate all 7 mandatory compliance gates and return a frozen typed PublishReadinessContract."""
    root = Path(project_root).resolve()
    is_pub, matched_surface = detect_publishing_command(command_line) if command_line else (False, "")
    blocking_reasons: list[str] = []
    remediations: list[str] = []
    gates_passed = 0

    limited = scope_reason(root)
    if limited:
        advice = "Review the saved project folders before a whole-project release."
        return PublishReadinessContract(False, is_pub, matched_surface, "unavailable", 0.0, (limited,), (advice,),
                                        educational_guidance=(build_educational_guidance(limited, advice),))
    active = workspace_selection(root)["compliance_mode"]
    requested = normalize_compliance_mode(tier_override) if tier_override is not None else active
    tier = max((active, requested), key=COMPLIANCE_MODE_RANKS.__getitem__)
    recon = scan_target_project(root)
    try:
        reason = review_reason(root, recon, destination)
    except (OSError, ValueError):
        reason = "CHECK_POLICY_UNAVAILABLE"
    if reason:
        blocking_reasons.append(reason)
        if reason.startswith("CHECK_WEBSITE_"):
            remediations.append("Open Studio → Readiness → Live monitoring and check the website policy versions.")
        else:
            remediations.append("Open Studio → Readiness → Policy review and check the current local copies.")
    if matched_surface == "social_video_platforms":
        # A command string alone cannot establish which bytes and account an uploader will use.
        blocking_reasons.append("CHECK_DESTINATION_REQUIRED: Upload needs an export and destination review.")
        remediations.append("Prepare a reviewed export with its account, audience and visibility.")
    if recon.get("unreadable_count", 0):
        blocking_reasons.append("SCAN_INCOMPLETE: Some project files could not be read.")
        remediations.append("Restore access and repeat the check before releasing.")
    data_dir = _resolve_active_data_dir(root)
    charter_path = root / "governance" / "AIMS_AND_GDPR_CHARTER.json"
    covenant_path = root / "governance" / "HUMAN_AI_COMPLIANCE_COVENANT.json"
    key_path = data_dir / "anchors" / "fim_session.key"
    db_path = data_dir / "worm_ledger.sqlite3"
    anchor_path = data_dir / "anchors" / "fim_anchor.json"

    # Gate 1: Signed Covenant, Charter & CORE_VALUES.md hash binding
    charter_ok, charter_data, charter_msg = _verify_charter_structure(charter_path)
    covenant_ok = False
    covenant_data: dict[str, Any] = {}
    if _is_regular_non_symlink(covenant_path) and _is_regular_non_symlink(key_path) and len(key_path.read_bytes()) == 64:
        raw_k = key_path.read_bytes()
        hmac_key = derive_fim_hmac_key(raw_k[:32], raw_k[32:])
        covenant_ok, cov_msg = verify_human_ai_covenant(covenant_path, hmac_key)
        if covenant_ok:
            covenant_data = json.loads(covenant_path.read_text(encoding="utf-8"))
            expected_cv_sha = str(covenant_data.get("core_values_sha256", "")).strip()
            if expected_cv_sha:
                cv_path = root / "governance" / "CORE_VALUES.md"
                if not _is_regular_non_symlink(cv_path):
                    covenant_ok, cov_msg = False, "Missing or symlinked governance/CORE_VALUES.md bound by covenant"
                else:
                    actual_cv_sha = hashlib.sha256(cv_path.read_bytes()).hexdigest()
                    if not hmac.compare_digest(expected_cv_sha, actual_cv_sha):
                        covenant_ok, cov_msg = False, "CORE_VALUES.md SHA-256 mismatch against signed covenant"
    else:
        cov_msg = "Missing governance/HUMAN_AI_COMPLIANCE_COVENANT.json or FIM session key"

    if charter_ok and covenant_ok:
        gates_passed += 1
    else:
        blocking_reasons.append(f"GATE_1_GOVERNANCE_ARTIFACTS: {charter_msg if not charter_ok else cov_msg}")
        remediations.append("Run bootstrap_project() to generate signed HUMAN_AI_COMPLIANCE_COVENANT.json and Charter.")

    is_skip_mode = tier == "skip"
    eval_tier = "enterprise" if is_skip_mode else tier
    packs = set(covenant_data.get("regional_industry_packs", []))
    commercial = bool(covenant_data.get("commercial_publishing", True))

    # Gate 2: WORM SQLite ledger & 0 unhealed integrity alerts
    ledger: PersistentWormLedgerFIM | None = None
    if _is_regular_non_symlink(db_path) and _is_regular_non_symlink(anchor_path) and _is_regular_non_symlink(key_path):
        ledger = PersistentWormLedgerFIM(root)
        fim_alerts = evaluate_gate2_fim(root, ledger, covenant_data if covenant_ok else {}, tier)
        if not fim_alerts:
            gates_passed += 1
        else:
            blocking_reasons.append(f"GATE_2_WORM_FIM_DRIFT: Unhealed integrity alerts: {', '.join(fim_alerts)}")
            remediations.append("Restore modified protected governance/hook files or seal an authorized checkpoint.")
    else:
        blocking_reasons.append("GATE_2_WORM_LEDGER_MISSING: WORM SQLite ledger or fim_anchor.json missing.")
        remediations.append("Initialize the socketless WORM SQLite ledger via bootstrap_project().")

    # Gate 3: 0 hardcoded secrets & 0 forbidden copyleft/NC licenses
    secrets_found = recon["secret_exposures"]
    bad_licenses = _scan_forbidden_licenses(root, recon) if commercial else []
    if not secrets_found and not bad_licenses:
        gates_passed += 1
    else:
        if secrets_found:
            sec_desc = ", ".join(f"{s['kind']} in {s['path']}" for s in secrets_found)
            blocking_reasons.append(f"GATE_3_SECRET_EXPOSURE: Hardcoded credentials detected ({sec_desc}).")
            remediations.append("Remove hardcoded API keys/private keys from source files and load via secret vault/env.")
        if bad_licenses:
            blocking_reasons.append(f"GATE_3_FORBIDDEN_LICENSE: Restricted commercial licenses found ({', '.join(bad_licenses)}).")
            remediations.append("Migrate away from AGPL-3.0/GPL-3.0/CC-BY-NC/non-commercial licenses before commercial release.")

    # Gate 4. A command never establishes which media will be released.
    enforce_media = eval_tier in ("builder", "enterprise", "emergency") or "creator_c2pa_shield" in packs
    scoped = (media_selection is not None and not command_line and destination and tier == "builder"
              and charter_ok and covenant_ok and charter_data.get("actor_role") == "creator"
              and covenant_data.get("actor_role") == "creator"
              and covenant_data.get("core_values_mode") in ("statutory_floor_only", "founder_default"))
    reason = ""
    if scoped:
        from bootstrap.media_provenance import check_selection
        try:
            reason = check_selection(root, destination, media_selection)
        except Exception:
            reason = "GATE_4_MEDIA_RECHECK"
    elif enforce_media:
        unsigned = [p for p in recon["unsigned_synthetic_media"]
                    if p.startswith(("public/", "assets/", "media/", "static/"))
                    or Path(p).suffix.lower() in (".mp4", ".mov", ".wav", ".mp3")]
        if unsigned:
            reason = "GATE_4_UNSIGNED_SYNTHETIC_MEDIA: No recognized C2PA/ISCC marker detected for " + ", ".join(unsigned)
    if reason:
        blocking_reasons.append(reason)
        remediations.append("Review the source records and project requirements in Project media.")
    else:
        gates_passed += 1

    # Gate 5: Legal-policy sync check (PRIVACY.md & TERMS.md) + OSS attribution/notice check
    ai_or_data = bool(recon["detected_ai_sdks"] or recon["personal_data_handlers"] or recon["detected_vector_dbs"])
    enforce_legal = eval_tier in ("builder", "enterprise", "emergency") and ai_or_data
    legal_ok = True
    if enforce_legal:
        need_ai = bool(recon["detected_ai_sdks"])
        # Use only the scanned project bytes. Platform copies and script text
        # cannot supply evidence for a project's published notices.
        candidates = [doc for doc in recon.get("policy_documents", ())
                      if not doc["provider"] and doc["has_text"] and (not need_ai or doc["ai_mentioned"])]
        priv_ok = any(doc["kind"] == "privacy" and doc["data_mentioned"] for doc in candidates)
        terms_ok = any(doc["kind"] == "terms" for doc in candidates)
        legal_ok = priv_ok and terms_ok
        if not legal_ok:
            missing_docs = [name for name, ok in (("PRIVACY.md", priv_ok), ("TERMS.md", terms_ok)) if not ok]
            blocking_reasons.append(f"GATE_5_LEGAL_POLICY_DESYNC: Missing or incomplete AI/data disclosures in {', '.join(missing_docs)}.")
            remediations.append("Add PRIVACY.md and TERMS.md (or /privacy and /terms routes) disclosing AI SDK & data usage.")
    oss_ok = _check_oss_gate(root, commercial, blocking_reasons, remediations)
    if legal_ok and oss_ok:
        gates_passed += 1

    # Gate 6: Brand/trademark clearance receipt check (enterprise/emergency)
    if eval_tier not in ("enterprise", "emergency"):
        gates_passed += 1
    else:
        tm_path = root / "governance" / "BRAND_TRADEMARK_CLEARANCE.json"
        tm_ok = bool(covenant_data.get("brand_trademark_clearance_verified", False))
        if not tm_ok and _is_regular_non_symlink(tm_path):
            try:
                tm_doc = json.loads(tm_path.read_text(encoding="utf-8"))
                tm_ok = isinstance(tm_doc, dict) and (
                    tm_doc.get("cleared") is True or str(tm_doc.get("status", "")).upper() == "CLEARED"
                )
            except (OSError, ValueError):
                tm_ok = False
        if tm_ok:
            gates_passed += 1
        else:
            blocking_reasons.append("GATE_6_TRADEMARK_CLEARANCE_MISSING: Brand/trademark receipt required for enterprise/emergency.")
            remediations.append('Create governance/BRAND_TRADEMARK_CLEARANCE.json with {"status": "CLEARED", "cleared": true}.')

    # Gate 7: Zero PENDING step-up tickets (+ emergency PUBLISH_RELEASE tree-hash ticket)
    if ledger is None:
        blocking_reasons.append("GATE_7_STEPUP_SPOOL_UNAVAILABLE: WORM step-up spool not initialized.")
        remediations.append("Initialize WORM ledger via bootstrap_project() to enable step-up ticket verification.")
    else:
        pending = ledger.list_pending_tickets()
        emergency_ok = True
        tree_hash = ""
        if tier == "emergency":
            tree_hash = compute_project_tree_sha256(root)
            with ledger._locked_db() as conn:
                rows = conn.execute(
                    "SELECT ticket_id, semantic_target, action_summary FROM stepup_approval_spool WHERE status = 'APPROVED';"
                ).fetchall()
            emergency_ok = any(
                ("publish_release" in str(r[1]).casefold() or "publish_release" in str(r[2]).casefold())
                and ledger.is_ticket_approved(str(r[0]), tree_hash)
                for r in rows
            )
        if not pending and emergency_ok:
            gates_passed += 1
        else:
            if pending:
                ids = ", ".join(t["ticket_id"] for t in pending)
                blocking_reasons.append(f"GATE_7_PENDING_STEPUP_TICKETS: Unapproved step-up tickets ({ids}).")
                remediations.append(f"Approve pending step-up tickets ({ids}) with >=1500ms human review dwell.")
            if not emergency_ok:
                blocking_reasons.append(f"GATE_7_EMERGENCY_RELEASE_TICKET_MISSING: No approved PUBLISH_RELEASE ticket for tree {tree_hash[:16]}.")
                remediations.append(f"Spool and approve a PUBLISH_RELEASE step-up ticket bound to tree SHA-256 {tree_hash}.")

    notifications: list[dict[str, Any]] = []
    if is_skip_mode:
        kept_blocks, kept_rems = [], []
        for idx, reason in enumerate(blocking_reasons):
            rem = remediations[idx] if idx < len(remediations) else ""
            if is_shield_floor_reason(reason):
                kept_blocks.append(reason)
                kept_rems.append(rem)
            else:
                edu = build_educational_guidance(reason, rem)
                notifications.append({"severity": "NOTIFY_ONLY", "reason": reason, **edu})
        blocking_reasons, remediations = kept_blocks, kept_rems
        if notifications and ledger is not None and tier_override is None:
            try:
                ledger.append_audit_event("compliance_guardian", "NOTIFY_ONLY_COMPLIANCE_VIOLATION", {"compliance_mode": "skip", "rule_ids": [n["rule_id"] for n in notifications], "count": len(notifications)})
            except Exception:
                blocking_reasons.append("CHECK_LOG_UNAVAILABLE: Could not record the decision.")
                remediations.append("Restore the local decision log and retry.")
    score_pct = round((gates_passed / 7.0) * 100.0, 1)
    if scope_reason(root) or workspace_selection(root)["compliance_mode"] != active:
        blocking_reasons.append("SCAN_SCOPE_CHANGED: Project selection or settings changed.")
        remediations.append("Review the current settings and repeat the check.")
    edu_guidance = tuple(build_educational_guidance(r, remediations[i]) for i, r in enumerate(blocking_reasons))
    ready = len(blocking_reasons) == 0
    allowed = ready if (not command_line or is_pub) else True
    return PublishReadinessContract(
        allowed=allowed, is_publishing_command=is_pub, matched_publishing_surface=matched_surface,
        compliance_tier=tier, readiness_score_pct=score_pct, blocking_reasons=tuple(blocking_reasons),
        remediations=tuple(remediations), notifications=tuple(notifications), educational_guidance=edu_guidance,
    )


def evaluate_project_publish_readiness(project_root: Path, command_line: str = "", *, destination: str = "", media_selection=None) -> dict[str, Any]:
    """Evaluate all 7 mandatory compliance gates on project_root prior to release/deployment."""
    return evaluate_project_publish_readiness_typed(project_root, command_line, destination=destination,
                                                    media_selection=media_selection).to_dict()


def _run_hook_stdin(project_root: Path) -> int:
    raw = sys.stdin.read().strip() if not sys.stdin.isatty() else ""
    if not raw:
        sys.stderr.write("NOMOS_PUBLISH_BLOCKED: EMPTY_HOOK_STDIN_FAIL_CLOSED\n")
        return 2
    try:
        payload = json.loads(raw)
    except ValueError:
        sys.stderr.write("NOMOS_PUBLISH_BLOCKED: MALFORMED_HOOK_STDIN_JSON_FAIL_CLOSED\n")
        return 2
    if not isinstance(payload, dict):
        sys.stderr.write("NOMOS_PUBLISH_BLOCKED: NON_OBJECT_HOOK_STDIN_FAIL_CLOSED\n")
        return 2
    is_agy = "toolCall" in payload or "conversationId" in payload
    tool_call = payload.get("toolCall")
    inp = (tool_call.get("args") if isinstance(tool_call, dict) else {}) if is_agy else payload.get("tool_input", payload)
    if not isinstance(inp, dict):
        inp = {}
    raw_cmd = inp.get("CommandLine") or inp.get("command") or inp.get("cmd") or ""
    cmd = shlex.join(str(part) for part in raw_cmd) if isinstance(raw_cmd, (list, tuple)) else str(raw_cmd)
    if not cmd:
        if is_agy:
            sys.stdout.write(json.dumps({"decision": "allow"}) + "\n")
        return 0
    res = evaluate_project_publish_readiness(project_root, command_line=cmd)
    if res["allowed"]:
        if is_agy:
            sys.stdout.write(json.dumps({"decision": "allow"}) + "\n")
        return 0
    msg = "NOMOS_PUBLISH_BLOCKED: " + " | ".join(res["blocking_reasons"]) + " || REMEDIATION: " + " | ".join(res["remediations"])
    if is_agy:
        sys.stdout.write(json.dumps({"decision": "deny", "reason": msg}) + "\n")
        return 0
    sys.stderr.write(msg + "\n")
    return 2


def cli_check_publish(workspace: str | Path = ".", command: str = "") -> int:
    """CLI helper invoked by `./compliahead publish-check`."""
    res = evaluate_project_publish_readiness(Path(workspace).resolve(), command_line=command)
    stream = sys.stdout if res["allowed"] else sys.stderr
    stream.write(json.dumps(res, indent=2, sort_keys=True) + "\n")
    return 0 if res["allowed"] else 2


def main() -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="CompliAhead Unfailing Publishing Gate")
    parser.add_argument("--project-root", "--workspace", dest="project_root", default=".", help="Target repository directory")
    parser.add_argument("--command", default="", help="Shell command line to evaluate")
    parser.add_argument("--git-hook", choices=("pre-commit", "pre-push"), default="")
    parser.add_argument("--hook-stdin", action="store_true", help="Read agent PreToolUse JSON from stdin")
    args = parser.parse_args()
    root = Path(args.project_root).resolve()
    if args.hook_stdin:
        return _run_hook_stdin(root)
    cmd = "git push" if args.git_hook == "pre-push" else args.command
    res = evaluate_project_publish_readiness(root, command_line=cmd)
    if args.git_hook == "pre-commit":
        crit = [b for b in res["blocking_reasons"] if b.startswith(("GATE_2_", "GATE_3_"))]
        if crit:
            sys.stderr.write("NOMOS_PRE_COMMIT_BLOCKED:\n  " + "\n  ".join(crit) + "\n")
            return 2
        if res.get("notifications"):
            rids = ", ".join(str(n.get("rule_id", "")) for n in res["notifications"][:5])
            sys.stderr.write(f"NOMOS_NOTIFY_ONLY_ADVISORY: {len(res['notifications'])} item(s) ({rids}) — Fix: run ./compliahead publish-check\n")
        return 0
    if not res["allowed"]:
        sys.stderr.write(json.dumps(res, indent=2, sort_keys=True) + "\n")
        return 2
    if args.git_hook == "pre-push" and res.get("notifications"):
        rids = ", ".join(str(n.get("rule_id", "")) for n in res["notifications"][:5])
        sys.stderr.write(f"NOMOS_NOTIFY_ONLY_ADVISORY: {len(res['notifications'])} compliance item(s) ({rids}) — Fix: open Studio (/studio?view=organizer) or run ./compliahead publish-check\n")
    sys.stdout.write(json.dumps(res, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
