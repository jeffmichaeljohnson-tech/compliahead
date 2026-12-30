"""Compliance Level Launch, Skip (Notify-Only) & Real-Time Gate Routes.

Exposes:
- `GET  /api/compliance-mode`
- `POST /api/compliance-mode`
- `POST /api/compliance-gate/evaluate`
"""

from __future__ import annotations

import re
import sqlite3
from typing import TYPE_CHECKING, Any

from bootstrap.compliance_modes import (
    build_educational_guidance, COMPLIANCE_MODE_RANKS, workspace_selection,
    evaluate_mode_aware_gate,
    load_workspace_compliance_mode,
    normalize_compliance_mode,
    save_workspace_compliance_mode,
)
from apps.autopilot.workspace_scope import load_saved_autopilot_settings
from apps.command_center.autopilot_detail_routes import load_onboarding_draft, onboarding_draft_lock
from bootstrap.publish_command_detector import detect_publishing_command
from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors
from engine.integrity_ledger import PersistentWormLedgerFIM

if TYPE_CHECKING:
    from apps.command_center.server import CommandCenterStudio

inferred_anger_or_yelling: bool = False

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("OpenAI/Anthropic/Generic API Key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"), "Remove the API key and load from environment/vault."),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghs|ghr)_[A-Za-z0-9]{16,}"), "Revoke the GitHub token and use short-lived credentials."),
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "Rotate the AWS key and use IAM roles/env vars."),
    ("Slack Token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}"), "Rotate the Slack token and inject via secret manager."),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}"), "Restrict and externalize the Google API key."),
    ("Private Key Material", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "Store private keys outside source control in a keystore."),
)
_DANGEROUS_EXEC_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("Remote Shell Pipe", re.compile(r"\b(?:curl|wget)\b[^\n|]{0,120}\|\s*(?:ba)?sh\b", re.I), "Download, verify checksum/signature, and inspect scripts before running."),
    ("Dynamic Code Exec", re.compile(r"\b(?:eval|exec)\s*\(", re.I), "Replace eval()/exec() with structured parsers or allowlisted dispatch."),
    ("Destructive Root Delete", re.compile(r"\brm\s+-[rRfF]{2,}\s+/(?:\s|$)"), "Use explicit scoped paths instead of recursive root deletion."),
)
_PII_PATTERN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")


def _current_worm_seq(studio: "CommandCenterStudio") -> int:
    ws = studio.workspace_root
    db = ws / ".nomos42_data" / "worm_ledger.sqlite3"
    key = ws / ".nomos42_data" / "anchors" / "fim_session.key"
    try:
        verify_no_symlink_ancestors(db, boundary=ws)
        verify_no_symlink_ancestors(key, boundary=ws)
    except (OSError, PermissionError, ValueError):
        return 0
    if not db.is_file() or db.is_symlink() or not key.is_file() or key.is_symlink():
        return 0
    try:
        ledger = PersistentWormLedgerFIM(ws)
        with ledger._locked_db() as conn:
            row = conn.execute("SELECT COALESCE(MAX(seq_no), 0) FROM worm_fim_checkpoints;").fetchone()
            return int(row[0]) if row else 0
    except (OSError, sqlite3.Error, ValueError, PermissionError):
        return 0


def selected_level(workspace_root):
    """Only explicit or locked choices take precedence over a new team-size suggestion."""
    state = workspace_selection(workspace_root)
    if state["source"] == "onboarding_scale" and not state["locked_tier"]:
        return None
    return state["compliance_mode"] if state["selected"] else None


def setup_level(workspace_root, requested, default):
    """Return the preview level and the conditional update to commit after a scan."""
    revision = load_onboarding_draft(workspace_root).get("compliance_mode_updated_ns")
    if requested is not None and str(requested).strip():
        tier = normalize_compliance_mode(requested)
        return tier, {"tier": tier, "revision": revision}
    saved = selected_level(workspace_root)
    if saved:
        return saved, {}
    return default, {"tier": default, "revision": revision, "inferred": True}


def _recent_notify_alerts(workspace_root: Path, limit: int = 8) -> list[dict[str, Any]]:
    """Read recent persisted NOTIFY_ONLY_COMPLIANCE_VIOLATION WORM events for passive OS-Layer display."""
    from bootstrap.compliance_modes import _ledger_if_present
    import json
    ledger = _ledger_if_present(workspace_root)
    if ledger is None:
        return []
    out: list[dict[str, Any]] = []
    try:
        with ledger._locked_db() as conn:
            rows = conn.execute(
                "SELECT event_type, payload_json, timestamp_ns FROM worm_audit_events "
                "WHERE event_type = 'NOTIFY_ONLY_COMPLIANCE_VIOLATION' ORDER BY event_id DESC LIMIT ?;",
                (int(limit),),
            ).fetchall()
        for r in rows:
            try:
                details = json.loads(r[1]) if r[1] else {}
            except ValueError:
                details = {}
            out.append({
                "severity": "NOTIFY_ONLY",
                "rule_ids": list(details.get("rule_ids") or []),
                "count": int(details.get("count") or 0),
                "ts_epoch": int(r[2] or 0) // 10**9 if len(r) > 2 else 0,
            })
    except (OSError, sqlite3.Error, ValueError, PermissionError):
        return []
    return out


def _sync_autopilot_profile_tier(workspace_root: Path, tier: str) -> None:
    """Keep autopilot_state.json onboarding_profile.compliance_tier synced (never mutates sealed Charter)."""
    from apps.autopilot.os_service import get_autopilot_service_state, persist_autopilot_state
    try:
        state = get_autopilot_service_state(workspace_root)
        if state.get("installed") or (workspace_root / ".nomos42_data" / "autopilot" / "autopilot_state.json").is_file():
            prof = dict(state.get("onboarding_profile") or {})
            prof["compliance_tier"] = tier
            state["onboarding_profile"] = prof
            persist_autopilot_state(workspace_root, state)
    except (OSError, ValueError, PermissionError):
        return


def _build_status_payload(studio: "CommandCenterStudio") -> dict[str, Any]:
    state = load_workspace_compliance_mode(studio.workspace_root)
    return {
        "ok": True,
        **state,
        "evaluation": "NOT_EVALUATED", "audit_ready_realtime": False,
        "active_blocking_reasons": [], "active_educational_guidance": [],
        "active_notifications": _recent_notify_alerts(studio.workspace_root), "readiness_score_pct": None,
        "worm_seq_no": _current_worm_seq(studio),
    }


def dispatch_compliance_mode_get(
    studio: "CommandCenterStudio",
    route: str,
) -> tuple[int, dict[str, str], bytes] | None:
    if route == "/api/compliance-mode":
        return studio._safe_json(_build_status_payload(studio))
    return None


def _evaluate_payload_shield(payload_text: str) -> list[dict[str, Any]]:
    """Scan action text/command for secrets, dangerous exec, PII, and compliance gap cues."""
    if not payload_text.strip():
        return []
    findings: list[dict[str, Any]] = []
    for label, pat, fix in _SECRET_PATTERNS:
        if pat.search(payload_text):
            reason = f"GATE_3_SECRET_EXPOSURE: {label} detected in action payload."
            findings.append({"rule_id": "GATE_3_SECRET_EXPOSURE", "severity": "CRITICAL", "reason": reason, **build_educational_guidance(reason, fix)})
    for label, pat, fix in _DANGEROUS_EXEC_PATTERNS:
        if pat.search(payload_text):
            reason = f"DYNAMIC_CODE_EXECUTION_RISK: {label} detected in action payload."
            findings.append({"rule_id": "DYNAMIC_CODE_EXECUTION_RISK", "severity": "HIGH", "reason": reason, **build_educational_guidance(reason, fix)})
    if _PII_PATTERN.search(payload_text):
        reason = "UNREDACTED_PII_DETECTED: SSN-format personal identifier found in payload."
        findings.append({"rule_id": "UNREDACTED_PII_DETECTED", "severity": "HIGH", "reason": reason, **build_educational_guidance(reason, "Redact personal identifiers before sending or logging.")})
    low = payload_text.lower()
    if "unsigned synthetic" in low:
        reason = "GATE_4_UNSIGNED_SYNTHETIC_MEDIA: Missing C2PA provenance metadata."
        findings.append({"rule_id": "GATE_4_UNSIGNED_SYNTHETIC_MEDIA", "severity": "COMPLIANCE", "reason": reason, **build_educational_guidance(reason, "Attach C2PA 2.1 / ISCC provenance metadata.")})
    if "missing privacy policy" in low:
        reason = "GATE_5_LEGAL_POLICY_DESYNC: Missing AI/data disclosure in Privacy/Terms."
        findings.append({"rule_id": "GATE_5_LEGAL_POLICY_DESYNC", "severity": "COMPLIANCE", "reason": reason, **build_educational_guidance(reason, "Update PRIVACY.md and TERMS.md with AI SDK disclosures.")})
    return findings


def dispatch_compliance_mode_post(
    studio: "CommandCenterStudio",
    route: str,
    payload: dict[str, Any],
) -> tuple[int, dict[str, str], bytes] | None:
    if route == "/api/compliance-mode":
        raw_mode = payload.get("compliance_mode") or payload.get("compliance_tier")
        if raw_mode is None:
            return studio._safe_json({"ok": False, "error": "COMPLIANCE_MODE_REQUIRED"}, 400)
        try:
            normalized = normalize_compliance_mode(raw_mode)
        except ValueError as exc:
            return studio._safe_json({"ok": False, "error": str(exc)}, 400)
        try:
            with onboarding_draft_lock(studio.workspace_root):
                if "level_revision" in payload:
                    current = workspace_selection(studio.workspace_root)
                    if payload["level_revision"] != current["level_revision"]:
                        return studio._safe_json({"ok": False, "error": "LEVEL_CHANGED"}, 409)
                save_workspace_compliance_mode(
                    studio.workspace_root,
                    normalized,
                    source="os_layer_launch_modal" if payload.get("source") == "os_layer_launch_modal" else "ui",
                    stepup_ticket_id=str(payload.get("stepup_ticket_id") or "").strip(),
                )
                _sync_autopilot_profile_tier(studio.workspace_root, normalized)
                saved = _build_status_payload(studio)
        except PermissionError as exc:
            return studio._safe_json({"ok": False, "error": str(exc)}, 403)
        except OSError:
            return studio._safe_json({"ok": False, "error": "LEVEL_UNAVAILABLE"}, 503)
        if not saved["selected"] or saved["compliance_mode"] != normalized:
            return studio._safe_json({"ok": False, "error": "LEVEL_UNCONFIRMED"}, 409)
        return studio._safe_json(saved)

    if route == "/api/compliance-gate/evaluate":
        cmd = payload.get("command_line", "git push")
        action_text = payload.get("payload_text", "")
        if (type(cmd) is not str or not cmd.strip() or len(cmd) > 16384 or "\x00" in cmd
                or type(action_text) is not str or len(action_text) > 16384):
            return studio._safe_json({"ok": False, "allowed": False, "error": "INVALID_ACTION"}, 400)
        log_worm = payload.get("log_worm", True)
        if type(log_worm) is not bool:
            return studio._safe_json({"ok": False, "allowed": False, "error": "INVALID_LOG_OPTION"}, 400)
        raw_override = payload.get("compliance_mode")
        override_mode = None
        if raw_override is not None and str(raw_override).strip():
            try:
                override_mode = normalize_compliance_mode(raw_override)
            except ValueError as exc:
                return studio._safe_json({"ok": False, "error": str(exc)}, 400)

        active = workspace_selection(studio.workspace_root)["compliance_mode"]
        if override_mode and COMPLIANCE_MODE_RANKS[override_mode] < COMPLIANCE_MODE_RANKS[active]:
            return studio._safe_json({"ok": False, "allowed": False, "error": "ACTIVE_MODE_REQUIRED"}, 403)
        try:
            if detect_publishing_command(cmd)[0] and not load_saved_autopilot_settings(studio.workspace_root)["configured"]:
                return studio._safe_json({"ok": False, "allowed": False, "error": "NO_FOLDERS"}, 409)
            res = evaluate_mode_aware_gate(studio.workspace_root, command_line=cmd,
                                           override_mode=override_mode, log_worm=log_worm)
        except (OSError, sqlite3.Error, ValueError, PermissionError, RuntimeError):
            return studio._safe_json({"ok": False, "allowed": False, "error": "CHECK_UNAVAILABLE"}, 503)
        # Screen both payload_text AND command_line against Shield security patterns.
        combined_text = f"{cmd}\n{action_text}" if action_text else cmd
        payload_findings = _evaluate_payload_shield(combined_text)
        if payload_findings:
            for item in payload_findings:
                is_sec = item["rule_id"].startswith(("GATE_1_", "GATE_2_", "GATE_3_", "SECRET_", "FIM_", "DYNAMIC_CODE_", "UNREDACTED_PII")) or item["severity"] in ("CRITICAL", "HIGH")
                if res["compliance_mode"] == "skip" and not is_sec:
                    res["notifications"].append({"severity": "NOTIFY_ONLY", **item})
                else:
                    res["blocking_reasons"].append(item["reason"])
                    res["educational_guidance"].append(
                        {k: item[k] for k in ("rule_id", "title", "detail", "why_it_matters", "how_to_fix", "standard_ref")}
                    )
                    if is_sec:
                        res["shield_floor_triggered"] = True
            res["remediations"] = [g["how_to_fix"] for g in res["educational_guidance"]]
        res["allowed"] = len(res["blocking_reasons"]) == 0 if (not cmd or res["is_publishing_command"] or res["shield_floor_triggered"]) else True
        res["blocked"] = not res["allowed"]
        res["audit_ready_realtime"] = bool(
            res["allowed"]
            and res["is_publishing_command"]
            and not res["blocked"]
            and not res.get("notifications")
            and res.get("compliance_mode") != "skip"
        )
        res["worm_seq_no"] = _current_worm_seq(studio)
        res["ok"] = True
        return studio._safe_json(res)

    return None


__all__ = ["dispatch_compliance_mode_get", "dispatch_compliance_mode_post"]
