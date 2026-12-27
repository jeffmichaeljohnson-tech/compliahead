"""Project observations shared by Studio report drafts. Keep source locations local."""
from __future__ import annotations

from datetime import datetime
import json
from pathlib import PurePosixPath
from typing import Any

from apps.autopilot.workspace_scope import ALLOWED_REGIONS, MAX_SELECTED_FOLDERS, project_checks_match, scan_result
from bootstrap.recon_signatures import MANIFEST_FILENAMES, VECTOR_DB_SIGNATURES
from bootstrap.scan_findings import SDK_MARKERS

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
    sdks = sorted(set(recon.get("detected_ai_sdks", ())).intersection(SDK_MARKERS))
    stores = sorted(set(recon.get("detected_vector_dbs", ())).intersection(VECTOR_DB_SIGNATURES))
    licenses = set(recon.get("detected_licenses", ()))
    manifests = recon.get("detected_manifests", ())
    kinds = {PurePosixPath(p).name for p in manifests}
    inventory = {
        "manifest_count": len(manifests),
        "manifest_types": sorted(kinds.intersection(MANIFEST_FILENAMES)),
        "sdk_markers": sdks, "license_markers": sorted(licenses & LICENSE_MARKERS),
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
            "data_field_pattern_count": recon["data_field_pattern_count"],
        }, "Confirm purposes, roles, recipients, transfers, retention and legal basis with the project owner."),
        "spdx": draft("Software inventory", inventory,
                      "SDK markers reflect recognized Python and JavaScript or TypeScript imports and dependency declarations. Confirm actual use, versions and licenses from build records."),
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


def _refuse_constant(name: str) -> Any:
    raise ValueError(f"JSON_NON_FINITE_CONSTANT:{name}")


REPORT_DECODER = json.JSONDecoder(parse_constant=_refuse_constant)


def load_report_json(raw: bytes | str) -> Any:
    """Strict JSON load shared by every site: UTF-8, no NaN/Infinity, deep nesting refused as ValueError."""
    try:
        return REPORT_DECODER.decode(raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw)
    except RecursionError as exc:
        raise ValueError("JSON_NESTING_TOO_DEEP") from exc


CLAUSE_CHECKS: tuple[dict[str, Any], ...] = tuple({"framework": f, "filename": n, "required_paths": tuple(ps)} for f, n, *ps in (
    ("ISO/IEC 42001", "03_ISO_42001_SOA_AND_READINESS.json", "iso_42001_controls_oracle", "publish_gate_readiness", "worm_binding"),
    ("EU AI Act Annex IV", "04_EU_AI_ACT_ANNEX_IV_DOSSIER.json", "regulation", "system_information.annex_iv_technical_dossier", "system_information.qms_clauses"),
    ("GDPR Art. 30 RoPA", "01_AI_SYSTEM_INVENTORY_AND_GDPR_ROPA.json", "gdpr_ropa.controller_details", "gdpr_ropa.cross_border_transfers", "gdpr_ropa.dpia_summary", "gdpr_ropa.erasure_mechanism_art_17"),
    ("NIST OSCAL Assessment Results", "05_NIST_OSCAL_CONTINUOUS_ASSESSMENT.json", "assessment-results.metadata", "assessment-results.import-ap", "assessment-results.results"),
))


def has_section(doc: Any, dotted: str) -> bool:
    node = doc
    for part in dotted.split("."):
        node = node.get(part) if isinstance(node, dict) else None
    return node not in (None, "", [], {})


def reported_scan_counts(manifest):
    """Only return bounded counts, separate from the file integrity verdict."""
    evidence = manifest.get("scan_evidence")
    counts = ("files_seen", "source_file_count", "text_files_read", "unreadable_count",
              "oversized_count", "verified_count", "control_count", "media_count", "policy_count")
    if (isinstance(evidence, dict) and all(type(evidence.get(k)) is int and 0 <= evidence[k] < 2**53 for k in counts)
            and evidence["verified_count"] <= evidence["control_count"]
            and evidence["source_file_count"] <= evidence["files_seen"]
            and evidence["text_files_read"] <= evidence["files_seen"]):
        return {k: evidence[k] for k in counts}
    return None


def draft_inventory_matches(manifest, checks, entries, enabled):
    """Check the draft list against selected markets and the actual report files."""
    regions = manifest.get("regions")
    rows, excluded = manifest.get("binder_deliverables"), manifest.get("excluded_deliverables")
    if (not isinstance(regions, list) or not 1 <= len(regions) <= len(ALLOWED_REGIONS)
            or any(region not in ALLOWED_REGIONS for region in regions) or len(set(regions)) != len(regions)
            or not isinstance(rows, list) or not isinstance(excluded, list)
            or len(rows) + len(excluded) != len(checks) or any(not isinstance(name, str) for name in excluded)):
        return False
    known = {check["filename"] for check in checks}
    expected = {name for name in known if enabled(name, regions)}
    if len(rows) != len(expected) or set(excluded) != known - expected:
        return False
    status = "PARTIAL" if manifest.get("status") == "PARTIAL" else "AUTO_GENERATED"
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("filename"), str) or row["filename"] not in expected:
            return False
        name = row["filename"]
        raw = entries.get("audit_binder/" + name)
        if (raw is None or type(row.get("bytes")) is not int or row["bytes"] != len(raw)
                or row.get("status") != status):
            return False
        expected.remove(name)
    return not expected


def scan_time_matches(record):
    """The human-readable UTC time and worker timestamp must describe one observation."""
    stamp, epoch = record.get("last_organized_iso"), record.get("last_organized_epoch")
    if (not isinstance(stamp, str) or len(stamp) != 20 or not stamp.isascii() or not stamp.endswith("Z")
            or type(epoch) not in (int, float) or epoch < 0):
        return False
    try:
        utc = datetime.fromisoformat(stamp)
    except ValueError:
        return False
    return utc.isoformat().replace("+00:00", "Z") == stamp and utc.timestamp() == epoch


def _release_matches(gate, evidence, limited):
    if not isinstance(gate, dict):
        return False
    if limited or evidence["result"] in ("EMPTY", "INCOMPLETE") or not evidence["control_count"]:
        return gate.get("allowed") is False and gate == _release_check({}, evidence, limited)
    score, blocks = gate.get("readiness_score_pct"), gate.get("blocking_count")
    return (gate.get("status") == "CHECKED" and gate.get("scope") == "Local publication checks only"
            and type(score) in (float, int) and 0 <= score <= 100
            and type(blocks) is int and 0 <= blocks < 2**53 and gate.get("allowed") is (blocks == 0))


def _coverage_matches(manifest, counts):
    scope = manifest.get("scan_scope")
    regions, excluded = manifest.get("regions"), manifest.get("excluded_deliverables")
    if (not isinstance(scope, dict) or scope.get("mode") not in ("workspace_only", "all_files")
            or not isinstance(regions, list) or not regions or any(r not in ("us", "eu", "global") for r in regions)
            or not isinstance(excluded, list) or not all(isinstance(f, str) for f in excluded)
            or not scan_time_matches(manifest)):
        return False
    limited, folders = scope["mode"] == "workspace_only", scope.get("folder_count")
    total, verified = counts["control_count"], counts["verified_count"]
    evidence = manifest["scan_evidence"]
    if (type(folders) is not int or not 0 <= folders <= MAX_SELECTED_FOLDERS or bool(folders) != limited
            or (limited and total) or manifest.get("status") != ("PARTIAL" if limited else "SCAN_COMPLETE")
            or type(manifest.get("total_count")) is not int or manifest["total_count"] != total
            or counts["policy_count"] > counts["text_files_read"]
            or counts["text_files_read"] + counts["media_count"] + counts["oversized_count"] > counts["files_seen"]
            or not project_checks_match(evidence)
            or evidence.get("result") != scan_result(evidence, limited)):
        return False
    percent = manifest.get("completion_percent")
    if not total:
        return "completion_percent" in manifest and percent is None
    return (type(percent) in (float, int) and 0 <= percent <= 100
            and abs(percent - verified * 100 / total) <= 0.005000001)


def _marker_list(values, known):
    return (isinstance(values, list) and len(values) <= len(known)
            and all(isinstance(v, str) and v in known for v in values) and len(set(values)) == len(values))


def _observations_match(doc, filename, manifest, counts, inventory):
    obs = doc.get("observations")
    limited = manifest["scan_scope"]["mode"] == "workspace_only"
    if (not isinstance(obs, dict) or doc.get("reason") != ("LIMITED_SCOPE" if limited else manifest["scan_evidence"]["result"])
            or any(not isinstance(doc.get(k), str) or not doc[k].replace("\ufeff", "").strip() for k in ("subject", "next_step"))):
        return False

    def same_count(field, expected):
        return type(field) is int and field == expected

    if filename.startswith(("01_", "02_", "04_")):
        markers = obs.get("sdk_markers")
        if not _marker_list(markers, SDK_MARKERS):
            return False
        # Compare only present reports. Some markets omit the processing and media drafts.
        if inventory.setdefault("sdk_markers", set(markers)) != set(markers):
            return False
    if filename.startswith("01_"):
        fields = obs.get("data_field_pattern_count")
        return same_count(obs.get("policy_documents"), counts["policy_count"]) and type(fields) is int and 0 <= fields <= 2
    if filename.startswith("02_"):
        kinds, other = obs.get("manifest_types"), obs.get("other_license_marker_count")
        return (_marker_list(kinds, MANIFEST_FILENAMES) and _marker_list(obs.get("license_markers"), LICENSE_MARKERS)
                and type(other) is int and 0 <= other < 2**53
                and type(obs.get("manifest_count")) is int and len(kinds) <= obs["manifest_count"] <= counts["files_seen"])
    if filename.startswith("04_"):
        return (same_count(obs.get("media_files"), counts["media_count"])
                and _marker_list(obs.get("storage_markers"), VECTOR_DB_SIGNATURES))
    if filename.startswith("05_"):
        workflows = obs.get("workflow_files")
        return (same_count(obs.get("source_files"), counts["source_file_count"]) and same_count(obs.get("mapped_framework_controls"), 0)
                and type(workflows) is int and 0 <= workflows <= counts["files_seen"])
    oracle = doc.get("iso_42001_controls_oracle")
    total, verified = counts["control_count"], counts["verified_count"]
    percent = oracle.get("completion_percent") if isinstance(oracle, dict) else None
    return (_release_matches(doc.get("publish_gate_readiness"), manifest["scan_evidence"], limited)
            and isinstance(oracle, dict) and same_count(oracle.get("total_count"), total)
            and same_count(oracle.get("verified_count"), verified)
            and same_count(obs.get("requirements_checked"), total)
            and same_count(obs.get("requirements_verified"), verified)
            and type(oracle.get("all_verified")) is bool and (not oracle["all_verified"] or 0 < total == verified)
            and "completion_percent" in oracle and type(percent) is not bool and percent == manifest["completion_percent"])


def reported_draft(manifest, counts):
    """Return only the validated time, scope summary and result alongside the counts."""
    scope = manifest["scan_scope"]
    return {**counts, "scanned_at": manifest["last_organized_iso"], "scope": scope["mode"], "regions": manifest["regions"],
            "folder_count": scope["folder_count"], "result": manifest["scan_evidence"]["result"]}


def draft_issues(doc, manifest, counts, filename, inventory):
    """File hashes alone cannot establish agreement between the scan and the reports."""
    if (counts is None or not isinstance(doc, dict) or not _coverage_matches(manifest, counts)
            or filename in manifest["excluded_deliverables"]
            or doc.get("generated_at") != manifest["last_organized_iso"]
            or any(json.dumps(doc.get(k), sort_keys=True) != json.dumps(manifest[k], sort_keys=True)
                   for k in ("scan_scope", "scan_evidence"))
            or not _observations_match(doc, filename, manifest, counts, inventory)):
        return ["scan_consistency"]
    if doc.get("report_format") != FORMAT or doc.get("status") != "NOT_EVALUATED":
        return ["draft_metadata"]
    return []


def section_checks(manifest, legacy, enabled):
    """Retain the original section requirements for pre-draft exports."""
    if manifest.get("report_format") != FORMAT:
        return legacy
    keys = ("iso_42001_controls_oracle", "observations.media_files",
            "observations.policy_documents", "observations.mapped_framework_controls", "observations.manifest_count")
    software = {"filename": "02_AI_SBOM_SPDX3.json", "framework": "Software inventory"}
    shared = ("subject", "generated_at", "scan_scope.mode", "scan_evidence.result", "next_step", "worm_binding")
    excluded, regions = manifest.get("excluded_deliverables"), manifest.get("regions")

    def required(filename):
        return not (isinstance(excluded, list) and filename in excluded
                    and isinstance(regions, list) and all(isinstance(r, str) for r in regions)
                    and not enabled(filename, regions))

    return [{**check, "required": required(check["filename"]),
             "required_paths": shared + (key,) + (check["required_paths"] if i == 0 else ())}
            for i, (check, key) in enumerate(zip((*legacy, software), keys, strict=True))]


def validate_report_files(manifest, directory, read_files, enabled):
    """Use the verifier's inventory, section and scan checks on the exact bytes to export."""
    counts = reported_scan_counts(manifest)
    checks = section_checks(manifest, CLAUSE_CHECKS, enabled)
    names = {c["filename"] for c in checks}
    rows = manifest["binder_deliverables"]
    if not isinstance(rows, list) or len(rows) > len(names) or any(r["filename"] not in names for r in rows):
        raise ValueError("Unexpected report list")
    reports = dict(read_files(directory, rows, 64))
    entries = {"audit_binder/" + name: raw for name, raw in reports.items()}
    if not draft_inventory_matches(manifest, checks, entries, enabled):
        raise ValueError("Draft inventory changed")
    inventory = {}
    for check in checks:
        name = check["filename"]
        if name not in reports:
            continue  # The inventory already accounted for regional exclusions.
        doc = load_report_json(reports[name])
        if draft_issues(doc, manifest, counts, name, inventory) or not all(has_section(doc, key) for key in check["required_paths"]):
            raise ValueError("Draft does not match the saved scan")
    return reports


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
