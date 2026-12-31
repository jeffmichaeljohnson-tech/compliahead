"""Studio previews, organizer actions, scan completion and shared onboarding settings."""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import hmac
import json
import os
import stat
from pathlib import Path
from typing import TYPE_CHECKING, Any

from apps.command_center.initial_core_values import draft_beliefs
from apps.autopilot.binder_inspection import apply_single_fix, build_fix_preview, inspect_deliverable, studio_binder
from apps.autopilot.binder_organizer import binder_synthesis_lock, get_or_create_background_worker
from apps.autopilot.os_service import (
    ALLOWED_CLOUD_SCOPES, ALLOWED_CPU_MODES, ALLOWED_WATCH_SCOPES,
    get_autopilot_service_state, persist_autopilot_state,
)
from apps.autopilot.service_manifests import _autopilot_dir
from apps.autopilot.workspace_scope import (
    ALLOWED_REGIONS, MAX_FOLDER_PATH_CHARS, MAX_SELECTED_FOLDERS,
    ScanUnavailable, check_scan_folders, normalize_selected_folders,
)
from bootstrap.compliance_modes import active_data_dir, level_revision, onboarding_draft_path
from bootstrap.covenant_core_values import verify_human_ai_covenant
from bootstrap.fs_atomic_writer import write_regular_file_atomic
from bootstrap.local_metadata import local_state_directory
from bootstrap.fs_file_lock import FileLockTimeout, exclusive_file_lock, workspace_rlock
from engine.integrity_ledger import derive_fim_hmac_key

if TYPE_CHECKING:
    from apps.command_center.server import CommandCenterStudio

inferred_anger_or_yelling: bool = False

ONBOARDING_ENUMS: dict[str, tuple[str, ...]] = {
    "draft_tier": ("shield", "builder", "enterprise", "emergency", "skip"),
    "scale": ("solo", "startup", "enterprise"),
    "surface": ("code_agents", "media_voice", "saas_api"),
    "watch_scope": tuple(sorted(ALLOWED_WATCH_SCOPES)),
    "cpu_mode": tuple(sorted(ALLOWED_CPU_MODES)),
    "core_values_mode": ("founder_default", "customize_sections", "bring_your_own", "statutory_floor_only"),
    "scene": ("glacier", "midnight", "graphite"),
}


_draft_path = onboarding_draft_path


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
        "signed": True,
        "status": "VERIFIED",
        "verification_reason": "VERIFIED",
        "covenant_model": str(data.get("covenant_model", "95_5_HUMAN_AI_COMPLIANCE_COVENANT"))[:64],
        "covenant_payload_sha256": payload_sha,
        "core_values_mode": str(data.get("core_values_mode", ""))[:40],
        "accountable_human_name": signer,
    }


def load_onboarding_draft(workspace_root: Path) -> dict[str, Any]:
    """Read the persisted Slides 1-6 draft, returning an empty dict when absent or unreadable."""
    path = _draft_path(workspace_root)
    if path.is_symlink() or not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def validate_onboarding_draft(raw: Any) -> tuple[dict[str, Any] | None, str]:
    """Allowlist every draft field; the browser's copy is never stored verbatim."""
    if not isinstance(raw, dict):
        return None, "ONBOARDING_STATE_OBJECT_REQUIRED"
    out: dict[str, Any] = {}
    for key, allowed in ONBOARDING_ENUMS.items():
        if key in raw:
            if str(raw[key]) not in allowed:
                return None, f"INVALID_{key.upper()}"
            out[key] = str(raw[key])
    if "draft_tier_revision" in raw:
        rev = raw["draft_tier_revision"]
        if "draft_tier" not in out or not isinstance(rev, str) or not (rev.isdecimal() and len(rev) <= 20):
            return None, "INVALID_DRAFT_TIER_REVISION"
        out["draft_tier_revision"] = rev
    if "regions" in raw:
        regions = raw["regions"]
        if not isinstance(regions, list) or any(str(r) not in ALLOWED_REGIONS for r in regions):
            return None, "INVALID_REGIONS"
        out["regions"] = [r for r in ALLOWED_REGIONS if r in {str(x) for x in regions}]
    try:
        out.update(draft_beliefs(raw))
    except ValueError:
        return None, "INVALID_CUSTOM_CORE_VALUES"
    if "state_markets" in raw:
        if not isinstance(raw["state_markets"], list):
            return None, "INVALID_STATE_MARKETS"
        out["state_markets"] = sorted({s.upper() for s in raw["state_markets"] if isinstance(s, str) and len(s) == 2})
    if "state_markets_revision" in raw:
        rev = raw["state_markets_revision"]
        if "state_markets" not in out or (rev is not None and (not isinstance(rev, str) or len(rev) > 64)):
            return None, "INVALID_STATE_MARKETS_REVISION"
        out["state_markets_revision"] = rev
    if "cloud_scopes" in raw:
        scopes = raw["cloud_scopes"]
        if not isinstance(scopes, list) or any(str(s) not in ALLOWED_CLOUD_SCOPES for s in scopes):
            return None, "INVALID_CLOUD_SCOPES"
        out["cloud_scopes"] = sorted({str(s) for s in scopes})
    if "selected_folders" in raw:
        folders = raw["selected_folders"]
        if not isinstance(folders, list) or len(folders) > MAX_SELECTED_FOLDERS or any(
            not isinstance(f, str) or len(f) > MAX_FOLDER_PATH_CHARS for f in folders
        ):
            return None, "INVALID_SELECTED_FOLDERS"
        out["selected_folders"] = list(folders)
    for key in ("always_on", "auto_stage_fixes", "beliefs_enabled", "v5_setup_completed", "quick_setup_completed", "commercial_publishing"):
        if key in raw:
            if not isinstance(raw[key], bool):
                return None, f"INVALID_{key.upper()}"
            out[key] = raw[key]
    if "slide" in raw:
        slide = raw["slide"]
        if isinstance(slide, bool) or not isinstance(slide, int) or not 1 <= slide <= 6:
            return None, "INVALID_SLIDE"
        out["slide"] = slide
    return out, ""


def dispatch_autopilot_detail_get(
    studio: "CommandCenterStudio", route: str, qs: dict[str, list[str]]
) -> tuple[int, dict[str, str], bytes] | None:
    item_id = str((qs.get("id") or [""])[0])[:128]
    if route in ("/api/autopilot/deliverable", "/api/autopilot/fix-preview"):
        inspect = inspect_deliverable if route.endswith("/deliverable") else build_fix_preview
        try:
            with studio_binder(studio.workspace_root) as (organizer, _):
                code, body = inspect(organizer, item_id)
        except ScanUnavailable as error:
            mismatch = route.endswith("/deliverable") and item_id == error.changed_report
            return studio._safe_json({"error": str(error), **({"digest_matches_manifest": False} if mismatch else {})}, 409)
        return studio._safe_json(body, code)
    from apps.command_center.onboarding_bootstrap_bridge import dispatch_bridge_get
    if (bridged := dispatch_bridge_get(studio, route, qs)) is not None:
        return bridged
    if route == "/api/autopilot/onboarding-state":
        return studio._safe_json({"ok": True, "onboarding_state": load_onboarding_draft(studio.workspace_root)})
    return None


@contextmanager
def onboarding_draft_lock(workspace_root: Path):
    """Serialize Studio level changes with onboarding writes, including across processes."""
    lock_file = _draft_path(workspace_root).with_name(".onboarding_state.lock")
    with workspace_rlock(workspace_root, "onboarding_draft"), local_state_directory(workspace_root, lock_file):
        with exclusive_file_lock(lock_file, timeout_sec=10.0):
            yield


class StaleLevel(ValueError):
    """A newer level selection superseded a wizard edit."""


def merge_and_save_onboarding_draft(workspace_root: Path, patch: dict[str, Any], *,
                                    expected_level_revision: int | None = None) -> dict[str, Any]:
    draft_file = _draft_path(workspace_root)
    with onboarding_draft_lock(workspace_root):
        current = load_onboarding_draft(workspace_root)
        if "draft_tier" in patch:
            revision = level_revision(current.get("compliance_mode_updated_ns"))
            if patch.get("draft_tier_revision", revision) != revision:
                raise StaleLevel
            patch = {**patch, "draft_tier_revision": revision}
        if "state_markets" in patch:
            current.pop("state_markets_revision", None)
        # A level explicitly saved after setup began takes priority over scan completion.
        if "compliance_mode" in patch and current.get("compliance_mode_updated_ns") != expected_level_revision:
            patch = {k: v for k, v in patch.items() if not k.startswith("compliance_mode")}
        merged = {**current, **patch}
        if patch.get("v5_setup_completed"):
            merged.pop("draft_tier", None)
            merged.pop("draft_tier_revision", None)
        write_regular_file_atomic(draft_file, json.dumps(merged, indent=2, sort_keys=True) + "\n", root_boundary=workspace_root)
        return merged


def dispatch_autopilot_detail_post(
    studio: "CommandCenterStudio", route: str, payload: dict[str, Any]
) -> tuple[int, dict[str, str], bytes] | None:
    ws = studio.workspace_root
    from apps.command_center.onboarding_bootstrap_bridge import dispatch_bridge_post
    if (bridged := dispatch_bridge_post(studio, route, payload)) is not None:
        return bridged
    if route == "/api/autopilot/apply-fixes":
        try:
            with studio_binder(ws) as (organizer, _):
                result = organizer.apply_current_drafts()
        except (OSError, ValueError):
            return studio._safe_json({"error": "DRAFTS_UNAVAILABLE"}, 409)
        return studio._safe_json({"ok": True, **result})

    if route == "/api/autopilot/check-folder":
        try:
            folders = normalize_selected_folders(ws, [payload.get("folder")])
            if not folders:
                raise ValueError("Empty folder")
            check_scan_folders(ws, folders)
        except (OSError, ValueError):
            return studio._safe_json({"error": "FOLDER_UNAVAILABLE"}, 400)
        return studio._safe_json({"folder": folders[0]})

    if route == "/api/autopilot/background":
        from apps.autopilot.background_status import response
        return response(studio, payload)
    if route == "/api/autopilot/apply-fix":
        try:
            with studio_binder(ws) as (organizer, _):
                code, body = apply_single_fix(organizer, str(payload.get("id", ""))[:128],
                                              str(payload.get("expected_sha256", "")))
        except ScanUnavailable as error:
            return studio._safe_json({"error": str(error)}, 409)
        return studio._safe_json(body, code)
    if route == "/api/autopilot/oss-notices/preview":
        from apps.autopilot.oss_notice_applier import preview_oss_notices
        try:
            code, body = preview_oss_notices(ws)
        except PermissionError as exc:
            return studio._safe_json({"error": f"OSS_NOTICES_FORBIDDEN:{type(exc).__name__}"}, 403)
        except (OSError, ValueError) as exc:
            return studio._safe_json({"error": f"OSS_NOTICES_UNAVAILABLE:{type(exc).__name__}"}, 400)
        return studio._safe_json(body, code)
    if route == "/api/autopilot/oss-notices/apply":
        raw_tid = payload.get("ticket_id", "")
        if not isinstance(raw_tid, str) or not raw_tid.strip():
            return studio._safe_json({"error": "STEPUP_TICKET_REQUIRED"}, 403)
        raw_bases = payload.get("expected_bases", {})
        if not isinstance(raw_bases, dict):
            return studio._safe_json({"error": "INVALID_EXPECTED_BASES"}, 400)
        from apps.autopilot.oss_notice_applier import apply_oss_notices
        try:
            code, body = apply_oss_notices(
                ws,
                expected_staged_bundle_sha256=str(payload.get("expected_staged_bundle_sha256", "")),
                expected_source_inputs_sha256=str(payload.get("expected_source_inputs_sha256", "")),
                expected_bases=raw_bases,
                ticket_id=raw_tid.strip(),
            )
        except PermissionError as exc:
            return studio._safe_json({"error": f"OSS_NOTICES_FORBIDDEN:{type(exc).__name__}"}, 403)
        except (OSError, ValueError) as exc:
            return studio._safe_json({"error": f"OSS_NOTICES_UNAVAILABLE:{type(exc).__name__}"}, 400)
        return studio._safe_json(body, code)
    if route == "/api/autopilot/cpu-mode":
        cpu_mode = str(payload.get("cpu_mode", ""))
        if cpu_mode not in ALLOWED_CPU_MODES:
            return studio._safe_json({"error": f"INVALID_CPU_MODE:{cpu_mode[:32]}"}, 400)
        try:
            with binder_synthesis_lock(ws, _autopilot_dir(ws)):
                state = get_autopilot_service_state(ws)
                state["cpu_mode"] = cpu_mode
                persist_autopilot_state(ws, state)
                worker = get_or_create_background_worker(ws, cpu_mode=cpu_mode, auto_start=False)
                return studio._safe_json({"ok": True, "service": state, "worker": worker.status_dict()})
        except PermissionError as exc:
            return studio._safe_json({"error": f"CPU_MODE_FORBIDDEN:{type(exc).__name__}"}, 403)
        except OSError as exc:
            return studio._safe_json({"error": f"CPU_MODE_UNAVAILABLE:{type(exc).__name__}"}, 503)
    if route == "/api/autopilot/onboarding-state":
        draft, err = validate_onboarding_draft(payload.get("state"))
        if draft is None:
            return studio._safe_json({"error": err}, 400)
        # Older desktop clients marked the preference card as a completed scan.
        # Only finish_scan can certify a scan or clear a pending level.
        if "v5_setup_completed" in draft:
            draft.setdefault("quick_setup_completed", draft.pop("v5_setup_completed"))
        try:
            merged = merge_and_save_onboarding_draft(ws, draft)
        except StaleLevel:
            return studio._safe_json({"error": "LEVEL_CHANGED"}, 409)
        except FileLockTimeout as exc:
            return studio._safe_json({"error": f"ONBOARDING_STATE_LOCK_TIMEOUT:{type(exc).__name__}"}, 503)
        except PermissionError as exc:
            return studio._safe_json({"error": f"ONBOARDING_STATE_FORBIDDEN:{type(exc).__name__}"}, 403)
        except OSError as exc:
            return studio._safe_json({"error": f"ONBOARDING_STATE_UNAVAILABLE:{type(exc).__name__}"}, 503)
        return studio._safe_json({"ok": True, "onboarding_state": merged})
    return None


__all__ = ["dispatch_autopilot_detail_get", "dispatch_autopilot_detail_post", "load_onboarding_draft",
           "merge_and_save_onboarding_draft", "validate_onboarding_draft", "load_covenant_status", "resolve_existing_fim_key_path"]
