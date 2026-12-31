"""
Signed Covenant Persistence for the Target Workspace (`apps/command_center/covenant_store.py`).

When the Studio signs the 95/5 Human-AI Compliance Covenant with an explicit accountable human
name and email, the rendered `governance/CORE_VALUES.md`, the signed
`governance/HUMAN_AI_COMPLIANCE_COVENANT.json`, and an accountable-human binding record are written
atomically (regular files, zero symlink traversal) inside the studio's target workspace root only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
import time
import unicodedata
from pathlib import Path
from typing import TYPE_CHECKING, Any

from bootstrap.compliance_modes import active_data_dir
from bootstrap.covenant_core_values import verify_human_ai_covenant
from bootstrap.fs_atomic_writer import write_regular_file_atomic
from engine.integrity_ledger import derive_fim_hmac_key

if TYPE_CHECKING:
    from apps.command_center.server import CommandCenterStudio

inferred_anger_or_yelling: bool = False

_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,253}\.[^@\s.]{2,63}$")
MAX_NAME_CHARS = 128
MAX_EMAIL_CHARS = 254
TIER_RANKS: dict[str, int] = {"skip": 0, "shield": 1, "builder": 2, "enterprise": 3, "emergency": 4}


def resolve_existing_fim_key_path(workspace_root: Path) -> Path:
    """Resolve active FIM HMAC key path (`NOMOS42_KEY_FILE` first, then active data dir) without creating files."""
    ext = os.environ.get("NOMOS42_KEY_FILE", "").strip()
    if ext:
        return Path(ext).expanduser()
    ws = Path(workspace_root)
    nomos_key = ws / ".nomos42_data" / "anchors" / "fim_session.key"
    if os.path.lexists(nomos_key):
        return nomos_key
    return active_data_dir(ws) / "anchors" / "fim_session.key"


def _unsigned_covenant(reason: str) -> dict[str, Any]:
    return {"signed": False, "status": reason, "verification_reason": reason,
            "covenant_model": "95_5_HUMAN_AI_COMPLIANCE_COVENANT", "covenant_payload_sha256": "",
            "core_values_mode": "", "accountable_human_name": ""}


def load_covenant_status(workspace_root: Path) -> dict[str, Any]:
    """Return cryptographically verified 95/5 Covenant status for `workspace_root` (`CLAUDE-P24-01`, `[F-06]`)."""
    ws = Path(workspace_root)
    gov = ws / "governance"
    cov_path = gov / "HUMAN_AI_COMPLIANCE_COVENANT.json"
    if gov.is_symlink() or cov_path.is_symlink() or not cov_path.is_file():
        return _unsigned_covenant("UNSIGNED")
    try:
        data = json.loads(cov_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return _unsigned_covenant("COVENANT_UNREADABLE")
    if not isinstance(data, dict):
        return _unsigned_covenant("COVENANT_NON_OBJECT_PAYLOAD")
    key_path = resolve_existing_fim_key_path(ws)
    if not os.path.lexists(key_path):
        return _unsigned_covenant("FIM_KEY_MISSING")
    try:
        if stat.S_ISLNK(os.lstat(key_path).st_mode) or not key_path.is_file():
            return _unsigned_covenant("FIM_KEY_SYMLINK_REJECTED")
        raw_key = key_path.read_bytes()
    except OSError:
        return _unsigned_covenant("FIM_KEY_UNREADABLE")
    if len(raw_key) != 64:
        return _unsigned_covenant("FIM_KEY_INVALID_LENGTH")
    ok, reason = verify_human_ai_covenant(dict(data), derive_fim_hmac_key(raw_key[:32], raw_key[32:]))
    if not ok:
        return _unsigned_covenant(reason)
    if "workspace_root" in data:
        cov_ws = str(data.get("workspace_root") or "").strip()
        try:
            ws_matches = bool(cov_ws) and Path(cov_ws).resolve() == ws.resolve()
        except OSError:
            ws_matches = False
        if not ws_matches:
            return _unsigned_covenant("WORKSPACE_MISMATCH")
    cv_path = gov / "CORE_VALUES.md"
    if cv_path.is_symlink():
        return _unsigned_covenant("CORE_VALUES_DRIFT")
    if data.get("core_values_sha256"):
        if not cv_path.is_file():
            return _unsigned_covenant("CORE_VALUES_DRIFT")
        try:
            actual_cv_sha = hashlib.sha256(cv_path.read_bytes()).hexdigest()
        except OSError:
            return _unsigned_covenant("CORE_VALUES_DRIFT")
        if not hmac.compare_digest(actual_cv_sha, str(data.get("core_values_sha256", ""))):
            return _unsigned_covenant("CORE_VALUES_DRIFT")
    payload_sha = str(data.get("covenant_payload_sha256", ""))[:64]
    ident_path = gov / "COVENANT_ACCOUNTABLE_HUMAN.json"
    signer = ""
    if not ident_path.is_symlink() and ident_path.is_file():
        try:
            ident = json.loads(ident_path.read_text(encoding="utf-8"))
            if isinstance(ident, dict) and hmac.compare_digest(str(ident.get("covenant_payload_sha256", "")), payload_sha):
                signer = str(ident.get("accountable_human_name", ""))[:128]
        except (OSError, ValueError):
            signer = ""
    return {
        "signed": True, "status": "VERIFIED", "verification_reason": "VERIFIED",
        "covenant_model": str(data.get("covenant_model", "95_5_HUMAN_AI_COMPLIANCE_COVENANT"))[:64],
        "covenant_payload_sha256": payload_sha, "core_values_mode": str(data.get("core_values_mode", ""))[:40],
        "accountable_human_name": signer,
    }


def validate_accountable_identity(raw_name: Any, raw_email: Any) -> tuple[dict[str, str] | None, str]:
    """Return ({name, email}, "") when both are valid, (None, "") when both are absent, or (None, error)."""
    name = unicodedata.normalize("NFKC", str(raw_name or "")).strip()
    email = str(raw_email or "").strip()
    if not name and not email:
        return None, ""
    if not name or len(name) > MAX_NAME_CHARS or any(unicodedata.category(c).startswith("C") for c in name):
        return None, "INVALID_ACCOUNTABLE_HUMAN_NAME"
    if len(email) > MAX_EMAIL_CHARS or not _EMAIL_RE.match(email):
        return None, "INVALID_ACCOUNTABLE_HUMAN_EMAIL"
    return {"name": name, "email": email}, ""


def persist_signed_covenant(
    workspace_root: Path,
    rendered_core_values_md: str,
    signed_covenant: dict[str, Any],
    identity: dict[str, str],
) -> list[str]:
    """Atomically write CORE_VALUES.md, the signed covenant JSON, and the accountable-human binding."""
    ws = Path(workspace_root).resolve()
    gov = ws / "governance"
    cv_path = gov / "CORE_VALUES.md"
    cov_path = gov / "HUMAN_AI_COMPLIANCE_COVENANT.json"
    ident_path = gov / "COVENANT_ACCOUNTABLE_HUMAN.json"
    write_regular_file_atomic(cv_path, rendered_core_values_md, root_boundary=ws)
    write_regular_file_atomic(cov_path, json.dumps(signed_covenant, indent=2, sort_keys=True) + "\n", root_boundary=ws)
    binding = {
        "accountable_human_name": identity["name"],
        "accountable_human_email": identity["email"],
        "covenant_payload_sha256": str(signed_covenant.get("covenant_payload_sha256", "")),
        "core_values_sha256": str(signed_covenant.get("core_values_sha256", "")),
        "recorded_epoch": int(time.time()),
        "epistemic_status": "BOUNDED_INFERENCE_SELF_ATTESTED_IDENTITY",
    }
    write_regular_file_atomic(ident_path, json.dumps(binding, indent=2, sort_keys=True) + "\n", root_boundary=ws)
    return [str(p.relative_to(ws)) for p in (cv_path, cov_path, ident_path)]


def check_tier_downgrade_guard(workspace_root: Path, requested_tier: str, stepup_ticket_id: str) -> str | None:
    """Block covenant tier downgrades unless a matching approved step-up ticket exists."""
    from engine.integrity_ledger import PersistentWormLedgerFIM

    cov_path = workspace_root / "governance" / "HUMAN_AI_COMPLIANCE_COVENANT.json"
    if not cov_path.is_file() or cov_path.is_symlink():
        return None
    try:
        existing = json.loads(cov_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    existing_tier = str(existing.get("compliance_tier", "")).strip().lower()
    if TIER_RANKS.get(requested_tier, 1) >= TIER_RANKS.get(existing_tier, 0):
        return None
    if stepup_ticket_id:
        ledger = PersistentWormLedgerFIM(workspace_root)
        target_hash = hashlib.sha256(f"tier_downgrade:{existing_tier}->{requested_tier}".encode("utf-8")).hexdigest()
        if ledger.is_ticket_approved(stepup_ticket_id, target_hash):
            return None
    return f"TIER_DOWNGRADE_STEPUP_REQUIRED:{existing_tier}->{requested_tier}"


def evaluate_questionnaire_post(studio: "CommandCenterStudio", payload: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
    """Evaluate discovery questionnaire choices and optionally sign/persist the 95/5 covenant."""
    from apps.autopilot.binder_organizer import binder_synthesis_lock
    from apps.command_center.onboarding_routes import limited_gate, project_folders
    from bootstrap.publish_gate import evaluate_project_publish_readiness
    from bootstrap.questionnaire_wizard import (
        ACCEPTED_CONFIRMATION_TOKENS,
        CORE_VALUES_MODES,
        render_project_core_values,
        sign_human_ai_covenant,
        validate_core_values_mode,
    )
    from bootstrap.repo_recon import scan_target_project
    from engine.integrity_ledger import PersistentWormLedgerFIM, derive_fim_hmac_key

    try:
        mode = validate_core_values_mode(payload.get("core_values_mode", "founder_default"))
    except ValueError as exc:
        return studio._safe_json({"error": f"INVALID_CORE_VALUES_MODE:{exc}"}, 400)

    raw_dis = payload.get("disabled_core_values_sections")
    if raw_dis is not None and not isinstance(raw_dis, list):
        return studio._safe_json({"error": "INVALID_DISABLED_CORE_VALUES_SECTIONS"}, 400)
    disabled_secs = [str(s).strip() for s in (raw_dis or []) if str(s).strip()]

    raw_custom = payload.get("custom_core_values_text", "")
    if raw_custom is not None and not isinstance(raw_custom, str):
        return studio._safe_json({"error": "INVALID_CUSTOM_CORE_VALUES:must_be_string"}, 400)
    try:
        rendered_cv = render_project_core_values(
            mode=mode, custom_text=raw_custom or "", disabled_sections=disabled_secs
        )
    except ValueError as exc:
        return studio._safe_json({"error": f"INVALID_CUSTOM_CORE_VALUES:{exc}"}, 400)

    cv_sha256 = hashlib.sha256(rendered_cv.encode("utf-8")).hexdigest()
    tier = str(payload.get("compliance_tier", "shield")).strip().lower()[:32] or "shield"
    if tier not in TIER_RANKS:
        return studio._safe_json({"error": f"INVALID_COMPLIANCE_TIER:{tier}"}, 400)
    proj_mode = str(payload.get("project_mode", "BROWNFIELD"))[:64]
    actor_role = str(payload.get("actor_role", "deployer"))[:64]
    raw_tracks = payload.get("regulatory_tracks")
    raw_packs = payload.get("regional_industry_packs")
    raw_surfs = payload.get("publishing_surfaces")
    tracks = [str(x) for x in raw_tracks] if isinstance(raw_tracks, list) and raw_tracks else ["iso_42001_42005_42006", "gdpr_iso_27701"]
    packs = [str(x) for x in raw_packs] if isinstance(raw_packs, list) and raw_packs else ["general_software"]
    surfs = [str(x) for x in raw_surfs] if isinstance(raw_surfs, list) and raw_surfs else ["git_push"]

    with binder_synthesis_lock(studio.workspace_root, studio.workspace_root / ".nomos42_data" / "autopilot"):
        folders = project_folders(studio)
        scan_res = scan_target_project(studio.workspace_root, selected_folders=folders)
        pub_res = (
            evaluate_project_publish_readiness(studio.workspace_root, "git push")
            if folders is None
            else limited_gate(folders)
        )
    mode_entry = next((m for m in CORE_VALUES_MODES if m.get("value") == mode or m.get("id") == mode), CORE_VALUES_MODES[0])

    covenant_preview = {
        "covenant_model": "95_5_HUMAN_AI_COMPLIANCE_COVENANT",
        "project_mode": proj_mode,
        "compliance_tier": tier,
        "core_values_mode": mode,
        "core_values_sha256": cv_sha256,
        "disabled_core_values_sections": disabled_secs,
        "actor_role": actor_role,
        "regulatory_tracks": tracks,
        "regional_industry_packs": packs,
        "publishing_surfaces": surfs,
        "beliefs_bound": list(mode_entry.get("invariants", [])),
        "accessibility_neutrality": {"all_caps_visual_clarity_enabled": True, "inferred_anger_or_yelling": False},
        "status": "READY_FOR_FOUNDER_SIGNATURE",
    }
    out: dict[str, Any] = {
        "project_scan": scan_res,
        "publish_readiness": pub_res,
        "covenant_preview": covenant_preview,
        "core_values_mode": mode,
        "core_values_sha256": cv_sha256,
        "rendered_core_values_md": rendered_cv,
    }
    if bool(payload.get("sign_covenant")):
        identity, identity_err = validate_accountable_identity(
            payload.get("accountable_human_name"), payload.get("accountable_human_email")
        )
        if identity_err:
            return studio._safe_json({"error": identity_err}, 400)
        downgrade_err = check_tier_downgrade_guard(
            studio.workspace_root, tier, str(payload.get("stepup_ticket_id", "")).strip()
        )
        if downgrade_err:
            return studio._safe_json({"error": downgrade_err}, 403)
        confirm_raw = str(payload.get("covenant_confirmation", "")).strip()
        norm_confirm = unicodedata.normalize("NFKC", confirm_raw).strip().casefold()
        if norm_confirm not in ACCEPTED_CONFIRMATION_TOKENS:
            return studio._safe_json({"error": "COVENANT_CONFIRMATION_REJECTED"}, 400)
        all_caps = bool(confirm_raw) and confirm_raw == confirm_raw.upper() and any(c.isalpha() for c in confirm_raw)
        q_for_sig = {
            "project_mode": proj_mode,
            "actor_role": actor_role,
            "compliance_tier": tier,
            "regulatory_tracks": tracks,
            "regional_industry_packs": packs,
            "publishing_surfaces": surfs,
            "core_values_mode": mode,
            "core_values_sha256": cv_sha256,
            "covenant_accepted": True,
            "accessibility_neutrality": {
                "all_caps_input_detected": all_caps,
                "inferred_anger_or_yelling": False,
                "tone_penalty": 0.0,
            },
        }
        ledger = PersistentWormLedgerFIM(studio.workspace_root)
        raw_key = ledger.key_path.read_bytes()
        hmac_key = derive_fim_hmac_key(raw_key[:32], raw_key[32:])
        out["signed_covenant"] = sign_human_ai_covenant(q_for_sig, hmac_key=hmac_key, workspace_root=studio.workspace_root)
        if identity is None:
            out["covenant_persisted"] = False
            out["covenant_persist_blocker"] = "ACCOUNTABLE_HUMAN_NAME_AND_EMAIL_REQUIRED"
        else:
            out["covenant_persisted"] = True
            out["persisted_paths"] = persist_signed_covenant(
                studio.workspace_root, rendered_cv, out["signed_covenant"], identity
            )
            out["accountable_human"] = identity
    return studio._safe_json(out)


__all__ = [
    "TIER_RANKS",
    "check_tier_downgrade_guard",
    "evaluate_questionnaire_post",
    "load_covenant_status",
    "persist_signed_covenant",
    "resolve_existing_fim_key_path",
    "validate_accountable_identity",
]
