"""
Audit Binder Inspection & Single-Fix Apply (`apps/autopilot/binder_inspection.py`).

Reads one deliverable with a re-hash against the organizer summary and an RFC 6962 inclusion proof,
previews one staged fix as a unified diff, and promotes one staged fix under a SHA-256 compare-and-swap.
A fix is promoted into `.nomos42_data/autopilot/applied_fixes/` only; project source files are never written.
"""

from __future__ import annotations

from contextlib import contextmanager
import difflib
import hashlib
import json
import re
from typing import Any

from apps.autopilot.binder_organizer import _SYNTHESIS_LOCK, AutopilotOrganizer, binder_synthesis_lock
from apps.autopilot.service_manifests import _autopilot_dir
from apps.autopilot.workspace_scope import ScanUnavailable, load_saved_autopilot_settings, require_exportable
from bootstrap.fs_atomic_writer import read_regular_file_bytes, write_regular_file_atomic
from engine.exporters import EvidenceExporter
from engine.integrity_ledger import compute_rfc6962_merkle_root

inferred_anger_or_yelling: bool = False

MAX_DIFF_LINES = 2000
_HEX64_RE = re.compile(r"[0-9a-f]{64}")


def compute_merkle_inclusion_proof(leaves: list[bytes], index: int) -> list[dict[str, str]]:
    """Return sibling hashes from leaf to root for the tree built by `compute_rfc6962_merkle_root`."""
    level = [hashlib.sha256(b"\x00" + leaf).digest() for leaf in leaves]
    proof: list[dict[str, str]] = []
    idx = index
    while len(level) > 1:
        sibling = idx + 1 if idx % 2 == 0 else idx - 1
        if sibling < len(level):
            proof.append({"position": "right" if idx % 2 == 0 else "left", "hash": level[sibling].hex()})
        level = [
            hashlib.sha256(b"\x01" + level[i] + level[i + 1]).digest() if i + 1 < len(level) else level[i]
            for i in range(0, len(level), 2)
        ]
        idx //= 2
    return proof


def verify_merkle_inclusion_proof(leaf: bytes, proof: list[dict[str, str]], expected_root_hex: str) -> bool:
    """Recompute the root from one leaf and its sibling path."""
    node = hashlib.sha256(b"\x00" + leaf).digest()
    for step in proof:
        sib = bytes.fromhex(step["hash"])
        node = hashlib.sha256(b"\x01" + (node + sib if step["position"] == "right" else sib + node)).digest()
    return node.hex() == expected_root_hex


def _find_worm_binding(doc: Any) -> dict[str, Any] | None:
    if not isinstance(doc, dict):
        return None
    for key in ("worm_anchor_binding", "worm_binding"):
        if isinstance(doc.get(key), dict):
            return doc[key]
    nested = doc.get("gdpr_ropa")
    return _find_worm_binding(nested) if isinstance(nested, dict) else None


@contextmanager
def studio_binder(root):
    """Use only the current saved selection, under the same lock as setup and scans."""
    with binder_synthesis_lock(root, _autopilot_dir(root)):
        if not load_saved_autopilot_settings(root)["configured"]:
            raise ScanUnavailable("SCAN_REQUIRED")
        organizer = AutopilotOrganizer.from_saved_state(root)
        summary = organizer.cached_summary()
        require_exportable(summary)
        yield organizer, summary


def inspect_deliverable(organizer: AutopilotOrganizer, doc_id: str) -> tuple[int, dict[str, Any]]:
    """Return one deliverable's text, re-computed digest, Merkle proof, and recorded WORM binding."""
    with _SYNTHESIS_LOCK:
        summary = organizer.cached_summary()
        items = [i for i in summary.get("binder_deliverables", []) if isinstance(i, dict)]
        match = next((i for i in items if i.get("filename") == doc_id), None)
        if match is None:
            return 404, {"error": "UNKNOWN_DELIVERABLE_ID"}
        filename = _safe_fix_filename(match.get("filename"))
        if filename is None:
            return 400, {"error": "INVALID_DELIVERABLE_FILENAME"}
        raw = _read_regular(organizer.binder_dir / filename, boundary=organizer.binder_dir)
        if raw is None:
            return 409, {"error": "DELIVERABLE_FILE_MISSING", "filename": filename}
        try:
            leaves = [bytes.fromhex(str(i.get("sha256", ""))) for i in items]
        except ValueError:
            return 409, {"error": "INVALID_MANIFEST_DIGEST"}

    computed = hashlib.sha256(raw).hexdigest()
    index = items.index(match)
    root = compute_rfc6962_merkle_root(leaves)
    proof = compute_merkle_inclusion_proof(leaves, index)
    try:
        doc: Any = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        doc = None
    return 200, {
        "ok": True,
        "id": match["filename"],
        "title": match.get("title", ""),
        "standard": match.get("standard", ""),
        "bytes": len(raw),
        "text": raw.decode("utf-8", errors="replace"),
        "sha256_recorded": match.get("sha256", ""),
        "sha256_computed": computed,
        "digest_matches_manifest": computed == match.get("sha256"),
        "merkle": {
            "algorithm": "RFC6962_SHA256",
            "scope": "binder_deliverables digests in organizer_summary.json",
            "leaf_index": index,
            "leaf_count": len(leaves),
            "root": root,
            "proof": proof,
            "proof_verifies": verify_merkle_inclusion_proof(leaves[index], proof, root),
        },
        "worm_binding_recorded": _find_worm_binding(doc),
        "worm_binding_current": EvidenceExporter(organizer.workspace_root).get_worm_anchor_binding(),
    }


def _find_fix(organizer: AutopilotOrganizer, fix_id: str) -> dict[str, Any] | None:
    fixes = organizer.cached_summary().get("staged_fixes", [])
    return next((f for f in fixes if isinstance(f, dict) and f.get("fix_id") == fix_id), None)


_SAFE_FIX_FILENAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,120}\Z")


def _safe_fix_filename(raw: Any) -> str | None:
    name = str(raw or "")
    if not _SAFE_FIX_FILENAME_RE.fullmatch(name) or ".." in name:
        return None
    return name


def _read_regular(path: Any, boundary: Any = None) -> bytes | None:
    try:
        if boundary is not None:
            return read_regular_file_bytes(path, boundary=boundary, single_link=True, max_bytes=2 * 1024 * 1024)
        if path.is_symlink() or not path.is_file():
            return None
        return path.read_bytes()
    except (OSError, PermissionError, ValueError):
        return None


def _applied_rel(organizer: AutopilotOrganizer, filename: str) -> str:
    try:
        return (organizer.applied_dir / filename).relative_to(organizer.workspace_root).as_posix()
    except ValueError:
        return f".nomos42_data/autopilot/applied_fixes/{filename}"


def _load_verified_staged_fix(organizer: AutopilotOrganizer, fix_id: str) -> tuple[bool, int, dict[str, Any]]:
    fix = _find_fix(organizer, fix_id)
    if fix is None:
        return False, 404, {"error": "UNKNOWN_FIX_ID"}
    filename = _safe_fix_filename(fix.get("filename"))
    if filename is None:
        return False, 400, {"error": "INVALID_FIX_FILENAME"}
    staged = _read_regular(organizer.fixes_dir / filename, boundary=organizer.fixes_dir)
    if staged is None:
        return False, 409, {"error": "STAGED_FIX_FILE_MISSING", "filename": filename}
    actual = hashlib.sha256(staged).hexdigest()
    if actual[:16] != fix.get("sha256"):
        return False, 409, {"error": "STAGED_FIX_CHANGED_SINCE_SCAN"}
    return True, 200, {"fix": fix, "filename": filename, "staged": staged, "actual": actual}


def build_fix_preview(organizer: AutopilotOrganizer, fix_id: str) -> tuple[int, dict[str, Any]]:
    """Return a unified diff of one staged fix against its currently applied copy."""
    with _SYNTHESIS_LOCK:
        ok, code, info = _load_verified_staged_fix(organizer, fix_id)
        if not ok:
            return code, info
        fix, filename, staged, actual = info["fix"], info["filename"], info["staged"], info["actual"]
        applied = _read_regular(organizer.applied_dir / filename, boundary=organizer.applied_dir)
    staged_txt = staged.decode("utf-8", errors="replace")
    applied_txt = "" if applied is None else applied.decode("utf-8", errors="replace")
    diff = list(
        difflib.unified_diff(
            applied_txt.splitlines(), staged_txt.splitlines(),
            fromfile=f"applied_fixes/{filename}" if applied is not None else "/dev/null",
            tofile=f"staged_fixes/{filename}", lineterm="",
        )
    )
    return 200, {
        "ok": True, "fix_id": fix_id, "title": fix.get("title", ""), "standard": fix.get("standard", ""),
        "filename": filename, "staged_sha256": actual,
        "applied_sha256": hashlib.sha256(applied).hexdigest() if applied is not None else "",
        "already_applied": applied == staged, "unified_diff": "\n".join(diff[:MAX_DIFF_LINES]),
        "diff_truncated": len(diff) > MAX_DIFF_LINES,
        "writes_to": _applied_rel(organizer, filename), "modifies_project_source": False,
    }


def apply_single_fix(organizer: AutopilotOrganizer, fix_id: str, expected_sha256: str) -> tuple[int, dict[str, Any]]:
    """Promote one staged fix only when its bytes still hash to the digest the reviewer previewed."""
    if not isinstance(expected_sha256, str) or not _HEX64_RE.fullmatch(expected_sha256):
        return 400, {"error": "EXPECTED_SHA256_REQUIRED"}
    with _SYNTHESIS_LOCK:
        ok, code, info = _load_verified_staged_fix(organizer, fix_id)
        if not ok:
            return code, info
        filename, staged, actual = info["filename"], info["staged"], info["actual"]
        if actual != expected_sha256:
            return 409, {"error": "STAGED_FIX_CHANGED_SINCE_PREVIEW", "staged_sha256": actual}
        write_regular_file_atomic(organizer.applied_dir / filename, staged, root_boundary=organizer.applied_dir)
        summary = organizer.build_full_audit_binder()
    return 200, {
        "ok": True, "fix_id": fix_id, "filename": filename, "applied_sha256": actual,
        "writes_to": _applied_rel(organizer, filename), "modifies_project_source": False, "organizer": summary,
    }


__all__ = [
    "apply_single_fix",
    "build_fix_preview",
    "compute_merkle_inclusion_proof",
    "inspect_deliverable",
    "verify_merkle_inclusion_proof",
]
