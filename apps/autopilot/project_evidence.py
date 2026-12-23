"""Project observations shared by Studio report drafts. Keep source locations local."""
from __future__ import annotations

from pathlib import PurePosixPath

from bootstrap.recon_signatures import AI_SDK_SIGNATURES, MANIFEST_FILENAMES, VECTOR_DB_SIGNATURES

FORMAT = "studio-project-review-v1"
LICENSE_MARKERS = frozenset(("MIT", "Apache-2.0", "GPL-3.0", "AGPL-3.0", "BSD-3-Clause", "CC-BY-NC"))
HTML_DRAFT = "WCAG_ACCESSIBILITY_AUTOFIX.html"


def public_scope(scope):
    return {"mode": scope["mode"], "folder_count": len(scope["selected_folders"])}


def public_manifest(summary):
    """Project an explicit set of shareable fields before hashing or signing."""
    if summary.get("status") == "NO_FOLDERS" and summary.get("binder_deliverables") == [] and summary.get("staged_fixes") == []:
        return {"report_format": FORMAT, "status": "NO_FOLDERS", "scan_scope": public_scope(summary["scan_scope"]),
                "binder_deliverables": [], "staged_fixes": [], "total_count": 0, "completion_percent": None}
    if summary.get("report_format") != FORMAT:
        raise ValueError("Rescan to prepare project reports")
    fields = ("report_format", "status", "scan_evidence", "total_count", "completion_percent",
              "last_organized_iso", "last_organized_epoch", "elapsed_ms", "cpu_threads_used",
              "regions", "auto_stage_fixes", "binder_deliverables", "excluded_deliverables")
    out = {k: summary[k] for k in fields}
    out["scan_scope"] = public_scope(summary["scan_scope"])
    out["staged_fixes"] = [row for row in summary["staged_fixes"] if row["filename"] != HTML_DRAFT]
    out["contents"] = "Project review drafts and any included examples. Source locations and HTML drafts stay local."
    return out


def requirement_counts(ready):
    """A requirements lock can list entries even when its prerequisite checks stopped evaluation."""
    total, verified = ready.get("total_count", 0), ready.get("verified_count", 0)
    if type(total) is not int or type(verified) is not int or not 0 <= verified <= total:
        raise ValueError("Invalid scan counts")
    if total and ready.get("genesis", {}).get("genesis_complete") is False:
        return 0, 0
    return total, verified


def _binding(record):
    if record.get("reason") == "LIMITED_SCOPE":
        return {"status": "NOT_EVALUATED", "reason": "LIMITED_SCOPE"}
    if not record.get("seq_no"):
        return {"status": "UNKNOWN", "reason": "NO_RECORDED_ANCHOR"}
    return {key: record[key] for key in ("seq_no", "chain_tip_hash", "merkle_root")}


def _release_check(pub, evidence, limited):
    reason = "LIMITED_SCOPE" if limited else evidence["result"]
    if limited or reason in ("EMPTY", "INCOMPLETE") or not evidence["control_count"]:
        return {"status": "NOT_EVALUATED", "allowed": False, "readiness_score_pct": None,
                "reason": reason if limited or reason in ("EMPTY", "INCOMPLETE") else "NO_CONTROL_RESULTS"}
    return {"status": "CHECKED", "allowed": pub.get("allowed") is True,
            "readiness_score_pct": pub.get("readiness_score_pct"),
            "scope": "Local publication checks only", "blocking_count": len(pub.get("blocking_reasons") or [])}


def project_reports(now, recon, scope, evidence, pub, ready, binding):
    """Use one scan for every report. No second read of source documents or manifests."""
    limited = scope["mode"] == "workspace_only"
    total, verified = evidence["control_count"], evidence["verified_count"]
    sdks = sorted(set(recon.get("detected_ai_sdks", ())).intersection(AI_SDK_SIGNATURES))
    stores = sorted(set(recon.get("detected_vector_dbs", ())).intersection(VECTOR_DB_SIGNATURES))
    licenses = set(recon.get("detected_licenses", ()))
    manifests = recon.get("detected_manifests", ())
    kinds = {PurePosixPath(p).name for p in manifests}
    inventory = {
        "manifest_count": len(manifests),
        "manifest_types": sorted(kinds.intersection(MANIFEST_FILENAMES)),
        "sdk_markers": sdks,
        "license_markers": sorted(licenses & LICENSE_MARKERS),
        "other_license_marker_count": len(licenses - LICENSE_MARKERS),
    }
    base = {"report_format": FORMAT, "generated_at": now, "scan_scope": public_scope(scope),
            "status": "NOT_EVALUATED", "reason": "LIMITED_SCOPE" if limited else evidence["result"],
            "worm_binding": _binding(binding), "scan_evidence": evidence}

    def draft(subject, observations, action):
        return {**base, "subject": subject, "observations": observations, "next_step": action}

    reports = {
        "gdpr-ropa": draft("Processing inventory", {
            "policy_documents": evidence["policy_count"], "sdk_markers": sdks,
            "data_field_pattern_count": len(recon.get("personal_data_handlers", ())),
        }, "Confirm purposes, roles, recipients, transfers, retention and legal basis with the project owner."),
        "spdx": draft("Software inventory", inventory,
                      "Confirm resolved components, versions and licenses from build records. Text matches alone cannot establish these."),
        "eu-annex4": draft("System documentation", {
            "sdk_markers": sdks, "storage_markers": stores, "media_files": evidence["media_count"],
        }, "Document intended use, system boundaries, dependencies, oversight and evaluation results."),
        "oscal": draft("Assessment planning", {
            "source_files": evidence["source_file_count"], "workflow_files": len(recon.get("ci_workflows", ())),
            "mapped_framework_controls": 0,
        }, "Select applicable controls and attach assessment procedures, results and supporting evidence."),
    }
    soa = draft("Project readiness", {"requirements_checked": total, "requirements_verified": verified},
                "Confirm applicability and review the supporting records for each requirement.")
    soa["publish_gate_readiness"] = _release_check(pub, evidence, limited)
    soa["iso_42001_controls_oracle"] = {
        "scope": "Local project requirements. Tests were not run by this scan.",
        "all_verified": bool(total and verified == total and ready.get("all_verified") is True),
        "verified_count": verified, "total_count": total,
        "completion_percent": round(verified * 100 / total, 2) if total else None,
    }
    return reports, soa


def section_checks(manifest, legacy):
    """Retain the original section requirements for pre-draft exports."""
    if manifest.get("report_format") != FORMAT:
        return legacy
    keys = ("iso_42001_controls_oracle", "observations.media_files",
            "observations.policy_documents", "observations.mapped_framework_controls", "observations.manifest_count")
    software = {"filename": "02_AI_SBOM_SPDX3.json", "framework": "Software inventory"}
    shared = ("subject", "generated_at", "scan_scope.mode", "scan_evidence.result", "next_step", "worm_binding")
    return [{**check, "required_paths": shared + (key,) + (check["required_paths"] if i == 0 else ())}
            for i, (check, key) in enumerate(zip((*legacy, software), keys, strict=True))]


def compare_history(local, embedded):
    """Compare actual checkpoints only. Empty histories establish no verified prefix."""
    if embedded is None:
        return local, None
    if local.get("reason") == "NO_LOCAL_LEDGER":
        return embedded, None
    if local["status"] == "BROKEN":
        return local, False
    if embedded["status"] == "BROKEN":
        return embedded, False
    if embedded["reason"] == "EMPTY_LEDGER":
        return embedded, None
    if local["reason"] == "EMPTY_LEDGER":
        return local, None
    tips = embedded["chain_hashes"]
    if embedded["status"] == "INTACT" and tips == local["chain_hashes"][:len(tips)]:
        return local, True
    return {**local, "status": "BROKEN", "reason": "SNAPSHOT_DIVERGES_FROM_LOCAL_LEDGER"}, False
