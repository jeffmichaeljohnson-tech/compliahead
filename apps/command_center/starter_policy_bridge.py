"""Non-overwriting starter compliance file creation (`apps/command_center/starter_policy_bridge.py`)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import TYPE_CHECKING, Any

from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors, write_regular_file_atomic
from bootstrap.repo_recon import scan_target_project

if TYPE_CHECKING:
    from apps.command_center.server import CommandCenterStudio

_ALLOWED_STARTER_ROOTS: frozenset[str] = frozenset({
    "PRIVACY.md",
    "TERMS.md",
    "governance/BRAND_TRADEMARK_CLEARANCE.json",
})
_MEDIA_EXTS: frozenset[str] = frozenset({
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".mp4", ".mov", ".wav", ".mp3", ".m4a",
})


def _validate_rel_path(prefix: str) -> str:
    if not isinstance(prefix, str) or len(prefix) > 512 or any(ord(ch) < 32 or ord(ch) == 127 for ch in prefix):
        raise ValueError("INVALID_PREFIX")
    if "\\" in prefix or prefix.startswith(("/", "~")) or ":" in prefix:
        raise ValueError("INVALID_PREFIX")
    cleaned = prefix.strip("/")
    if not cleaned:
        return ""
    for part in cleaned.split("/"):
        if part in ("", ".", ".."):
            raise ValueError("INVALID_PREFIX")
    return cleaned


def create_starter_policy_file(studio: "CommandCenterStudio", payload: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
    """Create a missing allowlisted compliance starter file without ever overwriting existing files."""
    if payload.get("confirm_create") is not True:
        return studio._safe_json({"ok": False, "error": "CONFIRM_CREATE_REQUIRED"}, 400)
    raw_target = str(payload.get("target_path") or "").strip().replace("\\", "/")
    try:
        rel = _validate_rel_path(raw_target)
    except ValueError:
        return studio._safe_json({"ok": False, "error": "INVALID_TARGET_PATH"}, 400)
    if not rel:
        return studio._safe_json({"ok": False, "error": "INVALID_TARGET_PATH"}, 400)
    ws = Path(studio.workspace_root).resolve()
    is_sidecar = False
    if rel not in _ALLOWED_STARTER_ROOTS:
        if rel.endswith(".c2pa.json"):
            media_rel = rel[: -len(".c2pa.json")]
            media_path = ws / media_rel
            if not media_rel or Path(media_rel).suffix.lower() not in _MEDIA_EXTS:
                return studio._safe_json({"ok": False, "error": "TARGET_NOT_ALLOWLISTED"}, 400)
            try:
                verify_no_symlink_ancestors(media_path, boundary=ws)
            except PermissionError:
                return studio._safe_json({"ok": False, "error": "SYMLINK_PATH_FORBIDDEN"}, 409)
            if media_path.is_symlink() or not media_path.is_file():
                return studio._safe_json({"ok": False, "error": "MEDIA_FILE_NOT_FOUND"}, 404)
            is_sidecar = True
        else:
            return studio._safe_json({"ok": False, "error": "TARGET_NOT_ALLOWLISTED"}, 400)

    target = ws / rel
    try:
        verify_no_symlink_ancestors(target.parent, boundary=ws)
    except PermissionError:
        return studio._safe_json({"ok": False, "error": "SYMLINK_PATH_FORBIDDEN"}, 409)
    if os.path.lexists(target):
        return studio._safe_json({"ok": False, "error": "FILE_ALREADY_EXISTS", "target_path": rel}, 409)

    recon = scan_target_project(ws)
    sdks = ", ".join(recon.get("detected_ai_sdks") or []) or "none detected"
    vdbs = ", ".join(recon.get("detected_vector_dbs") or []) or "none detected"
    if rel == "PRIVACY.md":
        content = (
            "# Privacy Policy (Draft Starter — Human Review Required)\n\n"
            "## AI Processing & Personal Data Disclosure\n"
            f"- Detected AI SDKs to review: {sdks}\n"
            f"- Detected data/vector stores to review: {vdbs}\n"
            "- Describe what personal data is collected, why it is processed, third-party AI recipients, retention period, and deletion instructions.\n"
        )
    elif rel == "TERMS.md":
        content = (
            "# Terms of Use (Draft Starter — Human Review Required)\n\n"
            "## AI Transparency & Automated Outputs\n"
            f"- Detected AI SDKs to review: {sdks}\n"
            "- Disclose where AI features are used, limitations of generated outputs, and how users can request human review.\n"
        )
    elif rel == "governance/BRAND_TRADEMARK_CLEARANCE.json":
        content = json.dumps({
            "status": "DRAFT_NEEDS_HUMAN_REVIEW",
            "cleared": False,
            "product_name": ws.name,
            "notes": "Complete deterministic brand vetting and human/counsel review before marking CLEARED.",
        }, indent=2, sort_keys=True) + "\n"
    else:
        media_rel = rel[: -len(".c2pa.json")]
        sha = hashlib.sha256((ws / media_rel).read_bytes()).hexdigest()
        content = json.dumps({
            "claim_generator": "CompliAheadStarter/23.0",
            "media_file": media_rel,
            "media_sha256": sha,
            "provenance_status": "DRAFT_RECORD_NEEDS_AUTHOR_ATTESTATION",
        }, indent=2, sort_keys=True) + "\n"

    write_regular_file_atomic(target, content, root_boundary=ws)
    return studio._safe_json({
        "ok": True,
        "created": True,
        "target_path": rel,
        "sha256": hashlib.sha256(content.encode("utf-8")).hexdigest()[:16],
        "is_sidecar": is_sidecar,
    })


__all__ = ["create_starter_policy_file"]
