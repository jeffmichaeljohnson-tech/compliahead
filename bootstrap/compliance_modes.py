"""CompliAhead Compliance Modes, Skip (Notify-Only) Policy & Real-Time Evaluation.

Enforces:
- Single precedence: locked covenant / charter tier ALWAYS overrides onboarding drafts.
- Monotonic downgrade ratchet (RF-APP-14) checked against both covenant and charter.
- Symlink-ancestor checks on every read and ledger probe.
- Shield security/FIM/secrets/license/step-up floor stays blocking in EVERY mode (including `skip`).
- In `skip` (notify-only) mode, compliance-tier violations emit educational alerts and WORM audit logs.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from pathlib import Path
from typing import Any

from bootstrap.brand_loader import resolve_workspace_data_dir
from bootstrap.compliance_mode_catalog import (
    COMPLIANCE_MODE_ALIASES,
    COMPLIANCE_MODE_RANKS,
    COMPLIANCE_MODE_SPECS,
    SPEC_BY_VALUE,
    build_educational_guidance,
)
from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors, write_regular_file_atomic
from engine.integrity_ledger import PersistentWormLedgerFIM

inferred_anger_or_yelling: bool = False


def normalize_compliance_mode(raw: Any) -> str:
    """Normalize a user-supplied compliance mode string (`notify_only` -> `skip`)."""
    token = str(raw or "").strip().lower().replace(" ", "_")
    if token not in COMPLIANCE_MODE_ALIASES:
        raise ValueError(f"UNKNOWN_COMPLIANCE_MODE:{token[:40]}")
    return COMPLIANCE_MODE_ALIASES[token]


def get_mode_spec(mode: str) -> dict[str, Any]:
    return dict(SPEC_BY_VALUE[normalize_compliance_mode(mode)])


def is_shield_floor_reason(reason: str) -> bool:
    """Return True if a gate reason belongs to the non-skippable Shield security/FIM/secrets floor."""
    rule_id = str(reason or "").split(":", 1)[0].strip().upper()
    return rule_id.startswith((
        "SCAN_", "CHECK_", "LIMITED_SCOPE", "NO_FOLDERS", "GATE_1_", "GATE_2_", "GATE_3_",
        "GATE_5_UNLICENSED_", "GATE_5_LICENSE_CONFLICT_", "GATE_5_MISSING_OSS_", "GATE_5_OSS_",
        "GATE_5_UNREADABLE_", "GATE_5_APACHE_", "GATE_7_",
        "SECRET_", "FIM_", "DYNAMIC_CODE_", "RESTRICTED_LICENSE", "PII_", "UNREDACTED_PII", "WEB3_WALLET",
    ))


def active_data_dir(workspace_root: Path) -> Path:
    resolved = resolve_workspace_data_dir(workspace_root, prefer_legacy_if_present=True)
    return resolved if resolved.is_dir() else (workspace_root / ".nomos42_data")


def onboarding_draft_path(workspace_root: Path) -> Path:
    return workspace_root / ".nomos42_data" / "autopilot" / "onboarding_state.json"


_active_data_dir = active_data_dir
_draft_file = onboarding_draft_path


def _read_json_regular(path: Path, *, root_boundary: Path) -> dict[str, Any]:
    try:
        verify_no_symlink_ancestors(path, boundary=root_boundary)
    except (OSError, PermissionError, ValueError):
        return {}
    if not path.is_file() or path.is_symlink():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _ledger_if_present(workspace_root: Path) -> PersistentWormLedgerFIM | None:
    data_dir = _active_data_dir(workspace_root)
    db_path = data_dir / "worm_ledger.sqlite3"
    key_path = data_dir / "anchors" / "fim_session.key"
    try:
        verify_no_symlink_ancestors(db_path, boundary=workspace_root)
        verify_no_symlink_ancestors(key_path, boundary=workspace_root)
    except (OSError, PermissionError, ValueError):
        return None
    if db_path.is_file() and not db_path.is_symlink() and key_path.is_file() and not key_path.is_symlink():
        try:
            return PersistentWormLedgerFIM(workspace_root)
        except (OSError, sqlite3.Error, ValueError, PermissionError):
            return None
    return None


def _count_notify_events(workspace_root: Path) -> int:
    ledger = _ledger_if_present(workspace_root)
    if ledger is None:
        return 0
    try:
        with ledger._locked_db() as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM worm_audit_events WHERE event_type = 'NOTIFY_ONLY_COMPLIANCE_VIOLATION';"
            ).fetchone()
            return int(row[0]) if row else 0
    except (OSError, sqlite3.Error, ValueError, PermissionError):
        return 0


def resolve_locked_governance_tier(workspace_root: Path) -> tuple[str, str]:
    """Return highest locked tier from covenant/charter (never overridden by onboarding draft)."""
    ws = Path(workspace_root).resolve()
    covenant = _read_json_regular(ws / "governance" / "HUMAN_AI_COMPLIANCE_COVENANT.json", root_boundary=ws)
    charter = _read_json_regular(ws / "governance" / "AIMS_AND_GDPR_CHARTER.json", root_boundary=ws)
    candidates: list[tuple[str, str]] = []
    for raw, src in (
        (covenant.get("compliance_tier"), "signed_covenant"),
        (charter.get("compliance_rigor_tier"), "governance_charter"),
        (charter.get("active_governance_profile"), "governance_charter"),
    ):
        if raw:
            try:
                candidates.append((normalize_compliance_mode(raw), src))
            except ValueError:
                continue
    if not candidates:
        return "", ""
    return max(candidates, key=lambda pair: COMPLIANCE_MODE_RANKS[pair[0]])


def check_mode_downgrade_allowed(workspace_root: Path, target_mode: str, stepup_ticket_id: str = "") -> str | None:
    """Return error string if lowering below a covenant/charter locked tier without approved ticket."""
    ws = Path(workspace_root).resolve()
    target = normalize_compliance_mode(target_mode)
    locked_tier, _src = resolve_locked_governance_tier(ws)
    if not locked_tier or COMPLIANCE_MODE_RANKS[target] >= COMPLIANCE_MODE_RANKS[locked_tier]:
        return None
    if stepup_ticket_id:
        ledger = _ledger_if_present(ws)
        if ledger is not None:
            target_hash = hashlib.sha256(f"tier_downgrade:{locked_tier}->{target}".encode("utf-8")).hexdigest()
            if ledger.is_ticket_approved(stepup_ticket_id, target_hash):
                return None
    return f"TIER_DOWNGRADE_STEPUP_REQUIRED:{locked_tier}->{target}"


def level_revision(updated_ns: int | None) -> str:
    """Use a string on the wire so JavaScript preserves every nanosecond."""
    return str(updated_ns or 0)


def workspace_selection(workspace_root: Path) -> dict[str, Any]:
    """Return active compliance mode; covenant/charter locked tier always wins over unsealed draft."""
    ws = Path(workspace_root).resolve()
    locked_tier, locked_src = resolve_locked_governance_tier(ws)
    draft = _read_json_regular(_draft_file(ws), root_boundary=ws)
    draft_selected = bool(draft.get("compliance_mode_selected"))
    draft_raw = str(draft.get("compliance_mode") or "").strip()

    draft_mode = ""
    if draft_selected and draft_raw:
        try:
            draft_mode = normalize_compliance_mode(draft_raw)
        except ValueError:
            draft_mode = ""

    if locked_tier and draft_mode:
        if COMPLIANCE_MODE_RANKS[draft_mode] >= COMPLIANCE_MODE_RANKS[locked_tier]:
            mode, selected, source = draft_mode, True, str(draft.get("compliance_mode_source") or "onboarding_state")
        else:
            draft_ticket = str(draft.get("compliance_mode_downgrade_ticket") or "").strip()
            if draft_ticket and check_mode_downgrade_allowed(ws, draft_mode, stepup_ticket_id=draft_ticket) is None:
                mode, selected, source = draft_mode, True, str(draft.get("compliance_mode_source") or "stepup_downgrade")
            else:
                mode, selected, source = locked_tier, True, locked_src
    elif locked_tier:
        mode, selected, source = locked_tier, True, locked_src
    elif draft_mode:
        mode, selected, source = draft_mode, True, str(draft.get("compliance_mode_source") or "onboarding_state")
    else:
        mode, selected, source = "builder", False, "unselected_default"

    return {
        "selected": selected,
        "first_launch_required": not selected,
        "level_revision": level_revision(draft.get("compliance_mode_updated_ns")),
        "compliance_mode": mode,
        "mode_spec": get_mode_spec(mode),
        "shield_floor_blocking": True,
        "source": source,
        "locked_tier": locked_tier,
        "available_modes": list(COMPLIANCE_MODE_SPECS),
    }


def load_workspace_compliance_mode(workspace_root: Path) -> dict[str, Any]:
    return {**workspace_selection(workspace_root), "notifications_count": _count_notify_events(workspace_root)}


def save_workspace_compliance_mode(
    workspace_root: Path,
    mode: Any,
    *,
    source: str = "ui",
    stepup_ticket_id: str = "",
) -> dict[str, Any]:
    """Persist compliance mode selection after downgrade-ratchet validation and WORM audit log."""
    ws = Path(workspace_root).resolve()
    target = normalize_compliance_mode(mode)
    err = check_mode_downgrade_allowed(ws, target, stepup_ticket_id=stepup_ticket_id)
    if err:
        raise PermissionError(err)

    draft_path = _draft_file(ws)
    verify_no_symlink_ancestors(draft_path, boundary=ws)
    draft = _read_json_regular(draft_path, root_boundary=ws)
    draft.update(
        {
            "compliance_mode": target,
            "compliance_mode_selected": True,
            "compliance_mode_source": str(source or "ui")[:48],
            "compliance_mode_downgrade_ticket": str(stepup_ticket_id or "").strip(),
            "compliance_mode_updated_ns": time.time_ns(),
        }
    )
    write_regular_file_atomic(draft_path, json.dumps(draft, indent=2, sort_keys=True) + "\n", root_boundary=ws)

    ledger = _ledger_if_present(ws)
    if ledger is not None:
        try:
            ledger.append_audit_event(
                "human_owner",
                "COMPLIANCE_MODE_SELECTED",
                {"compliance_mode": target, "source": str(source or "ui")[:48], "shield_floor_blocking": True},
            )
        except (OSError, sqlite3.Error, ValueError, PermissionError):
            pass
    return load_workspace_compliance_mode(ws)


def _append_notify_worm_event(workspace_root: Path, mode: str, command_line: str, notifications: list[dict[str, Any]]) -> bool:
    ledger = _ledger_if_present(workspace_root)
    if ledger is None or not notifications:
        return False
    try:
        ledger.append_audit_event(
            "compliance_guardian",
            "NOTIFY_ONLY_COMPLIANCE_VIOLATION",
            {
                "compliance_mode": mode,
                "command_line": command_line[:160],
                "rule_ids": [n["rule_id"] for n in notifications],
                "count": len(notifications),
            },
        )
        return True
    except (OSError, sqlite3.Error, ValueError, PermissionError):
        return False


def evaluate_mode_aware_gate(
    workspace_root: Path,
    *,
    command_line: str = "git push",
    override_mode: str | None = None,
    log_worm: bool = True,
) -> dict[str, Any]:
    """Evaluate publish/action readiness strictly for the selected mode (or notify-only in `skip`)."""
    from bootstrap.publish_gate import evaluate_project_publish_readiness_typed
    from bootstrap.publish_command_detector import detect_publishing_command

    ws = Path(workspace_root).resolve()
    state = load_workspace_compliance_mode(ws)
    mode = normalize_compliance_mode(override_mode) if override_mode is not None else state["compliance_mode"]
    active = state["compliance_mode"]
    # A comparison with notify-only may add advice, but cannot discard active requirements.
    compare = mode == "skip" and active != "skip"
    if not compare and COMPLIANCE_MODE_RANKS[mode] < COMPLIANCE_MODE_RANKS[active]:
        mode = active
    if command_line and not detect_publishing_command(command_line)[0]:
        return {"compliance_mode": mode, "mode_spec": get_mode_spec(mode), "allowed": True,
                "blocked": False, "shield_floor_blocking": True, "shield_floor_triggered": False,
                "is_publishing_command": False, "matched_publishing_surface": "", "readiness_score_pct": None,
                "blocking_reasons": [], "remediations": [], "notifications": [], "educational_guidance": [],
                "worm_event_logged": False, "audit_ready_realtime": False, "evaluation": "NOT_A_RELEASE",
                "conformity_note": "No publishing command recognized."}
    required = set()
    if compare:
        floor = evaluate_project_publish_readiness_typed(ws, command_line=command_line, tier_override=active)
        required = {r.partition(":")[0] for r in floor.blocking_reasons}
    probe_tier = "enterprise" if mode == "skip" else mode
    res = evaluate_project_publish_readiness_typed(ws, command_line=command_line, tier_override=probe_tier)

    rems = list(res.remediations)
    blocking_reasons: list[str] = []
    notifications: list[dict[str, Any]] = []
    guidance: list[dict[str, str]] = []

    if compare and required - {r.partition(":")[0] for r in res.blocking_reasons}:
        res, rems, mode = floor, list(floor.remediations), active
    for idx, reason in enumerate(res.blocking_reasons):
        rem = rems[idx] if idx < len(rems) else (rems[0] if rems else "")
        edu = build_educational_guidance(reason, rem)
        if mode == "skip" and reason.partition(":")[0] not in required and not is_shield_floor_reason(reason):
            notifications.append({"severity": "NOTIFY_ONLY", "rule_id": edu["rule_id"], "reason": reason, **edu})
        else:
            blocking_reasons.append(reason)
            guidance.append(edu)

    shield_floor_triggered = any(is_shield_floor_reason(r) for r in blocking_reasons)
    is_pub = res.is_publishing_command
    allowed = (not blocking_reasons) if (not command_line or is_pub or shield_floor_triggered) else True
    worm_logged = _append_notify_worm_event(ws, mode, command_line, notifications) if (log_worm and notifications) else False
    if log_worm and notifications and not worm_logged:
        allowed, shield_floor_triggered = False, True
        blocking_reasons.append("CHECK_LOG_UNAVAILABLE: The review could not be recorded.")
        guidance.append(build_educational_guidance(blocking_reasons[-1], "Restore the decision log and retry."))

    return {
        "compliance_mode": mode,
        "mode_spec": get_mode_spec(mode),
        "allowed": allowed,
        "blocked": not allowed,
        "shield_floor_blocking": True,
        "shield_floor_triggered": shield_floor_triggered,
        "is_publishing_command": is_pub,
        "matched_publishing_surface": res.matched_publishing_surface,
        "readiness_score_pct": res.readiness_score_pct,
        "blocking_reasons": blocking_reasons,
        "remediations": [g["how_to_fix"] for g in guidance],
        "educational_guidance": guidance,
        "notifications": notifications,
        "worm_event_logged": worm_logged,
        "audit_ready_realtime": False, "evaluation": "preview",
        "conformity_note": "Conformity: NOT CLAIMED (Local technical readiness check only.)",
    }


__all__ = [
    "COMPLIANCE_MODE_ALIASES",
    "COMPLIANCE_MODE_RANKS",
    "COMPLIANCE_MODE_SPECS",
    "active_data_dir",
    "build_educational_guidance",
    "check_mode_downgrade_allowed",
    "evaluate_mode_aware_gate",
    "get_mode_spec",
    "is_shield_floor_reason",
    "load_workspace_compliance_mode",
    "normalize_compliance_mode",
    "onboarding_draft_path",
    "resolve_locked_governance_tier",
    "save_workspace_compliance_mode",
]
