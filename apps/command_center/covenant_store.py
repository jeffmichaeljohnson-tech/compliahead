"""
Signed Covenant Persistence for the Target Workspace (`apps/command_center/covenant_store.py`).

When the Studio signs the 95/5 Human-AI Compliance Covenant with an explicit accountable human
name and email, the rendered `governance/CORE_VALUES.md`, the signed
`governance/HUMAN_AI_COMPLIANCE_COVENANT.json`, and an accountable-human binding record are written
atomically (regular files, zero symlink traversal) inside the studio's target workspace root only.
"""

from __future__ import annotations

import json
import re
import time
import unicodedata
from pathlib import Path
from typing import Any

from bootstrap.fs_atomic_writer import write_regular_file_atomic

inferred_anger_or_yelling: bool = False

_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,253}\.[^@\s.]{2,63}$")
MAX_NAME_CHARS = 128
MAX_EMAIL_CHARS = 254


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


__all__ = ["persist_signed_covenant", "validate_accountable_identity"]
