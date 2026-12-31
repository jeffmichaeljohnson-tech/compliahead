"""Schema-valid NIST OSCAL 1.1.2 & SPDX 3.0.1 JSON-LD exporters (`bootstrap/schema_valid_exporters.py`)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

inferred_anger_or_yelling: bool = False

OSCAL_VERSION = "1.1.2"
SPDX_CONTEXT_URL = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
SPDX_VERSION = "3.0.1"
EXPORTER_VERSION = "23.16.2"
_UUID_RE = re.compile(r"\A[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")
_RFC3339_UTC_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _det_uuid(label: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"https://compliahead.org/export/{label}"))


def _safe_scan(workspace_root: Path) -> dict[str, Any]:
    import apps.autopilot  # noqa: F401 - avoid pre-existing circular import inside bootstrap.media_replacements
    from bootstrap.repo_recon import scan_target_project

    return scan_target_project(Path(workspace_root).resolve())


def _safe_readiness(workspace_root: Path) -> dict[str, Any]:
    from platforms.agent_ecosystems.mcp_studio_assets import readiness_summary

    return readiness_summary(Path(workspace_root).resolve())


def export_oscal_1_1_2(workspace_root: Path) -> dict[str, Any]:
    """Emit schema-valid NIST OSCAL 1.1.2 `assessment-results` JSON from observed local signals."""
    ws = Path(workspace_root).resolve()
    now = _utc_now()
    scan = _safe_scan(ws)
    readiness = _safe_readiness(ws)
    project_key = ws.name or "workspace"

    missing_policies = list(scan.get("missing_legal_policies") or [])
    secret_hits = list(scan.get("secret_exposures") or [])
    unsigned_media = list(scan.get("unsigned_synthetic_media") or [])
    ai_sdks = sorted({str(x) for x in (scan.get("detected_ai_sdks") or []) if str(x).strip()})
    from shields.oss_license_inventory import scan_oss_license_inventory
    oss_inv = scan_oss_license_inventory(ws)
    oss_pkgs = oss_inv.get("packages") or []
    oss_restricted = [p for p in oss_pkgs if p.get("state") == "RESTRICTED_BLOCKED"]
    oss_conflicts = [p for p in oss_pkgs if p.get("conflicts") or p.get("state") == "AMBIGUOUS_NEEDS_COUNSEL"]
    oss_unlicensed = [p for p in oss_pkgs if p.get("ecosystem") == "vendored" and p.get("state") == "UNLICENSED_OR_CUSTOM_HOLD"]

    controls = ["iso42001-a.6", "eu-ai-act-art11", "gdpr-art30", "nist-ai-rmf-map-1.1", "c2pa-2.1-provenance"]
    observations: list[dict[str, Any]] = [
        {
            "uuid": _det_uuid(f"obs:{project_key}:recon"),
            "title": "Workspace static compliance signal scan",
            "description": (
                f"files_seen={int(scan.get('files_seen', 0))}, "
                f"ai_sdks={','.join(ai_sdks) or 'none'}, "
                f"oss_packages={len(oss_pkgs)}, "
                f"requirements_count={int(readiness.get('requirements_count', 0))}, "
                f"authority_key_enrolled={bool(readiness.get('authority_key_enrolled', False))}"
            ),
            "methods": ["EXAMINE"],
            "collected": now,
        }
    ]
    findings: list[dict[str, Any]] = []
    for kind, items, ctrl, severity_note in (
        ("missing-legal-policy", missing_policies, "gdpr-art30", "Legal policy document absent from workspace."),
        ("secret-pattern-hit", secret_hits, "iso42001-a.6", "Potential secret pattern detected; external access unknown."),
        ("unsigned-synthetic-media", unsigned_media, "c2pa-2.1-provenance", "Media file lacks verified C2PA provenance signature."),
        ("restricted-copyleft-or-nc-license", oss_restricted, "iso42001-a.6", "Restricted copyleft/NC dependency observed."),
        ("license-conflict", oss_conflicts, "iso42001-a.6", "Manifest vs license text conflict or ambiguous license; NEEDS_HUMAN_OR_COUNSEL_REVIEW."),
        ("unlicensed-or-unknown-dependency", oss_unlicensed, "iso42001-a.6", "Vendored dependency lacks license evidence; NEEDS_HUMAN_OR_COUNSEL_REVIEW."),
    ):
        if items:
            findings.append({
                "uuid": _det_uuid(f"finding:{project_key}:{kind}"),
                "title": f"Observed {kind} ({len(items)})",
                "description": f"{severity_note} Count={len(items)}. Conformity: NOT CLAIMED.",
                "target": {
                    "type": "objective-id",
                    "target-id": ctrl,
                    "status": {"state": "not-satisfied"},
                },
            })
    if not findings:
        findings.append({
            "uuid": _det_uuid(f"finding:{project_key}:none"),
            "title": "No local static blockers observed in sampled scope",
            "description": "Local static scan only; does not establish regulatory compliance. Conformity: NOT CLAIMED.",
            "target": {
                "type": "objective-id",
                "target-id": "iso42001-a.6",
                "status": {"state": "satisfied"},
            },
        })

    return {
        "assessment-results": {
            "uuid": _det_uuid(f"ar:{project_key}"),
            "metadata": {
                "title": "CompliAhead Local AI Governance Assessment Results (Conformity: NOT CLAIMED)",
                "last-modified": now, "version": EXPORTER_VERSION, "oscal-version": OSCAL_VERSION,
                "remarks": "Conformity: NOT CLAIMED. Generated locally from observed workspace signals.",
            },
            "import-ap": {"href": "#compliahead-local-assessment-plan"},
            "results": [{
                "uuid": _det_uuid(f"result:{project_key}"),
                "title": "Local Deterministic Governance Assessment",
                "description": f"Automated local scan of workspace '{project_key}'. Conformity: NOT CLAIMED.",
                "start": now,
                "reviewed-controls": {"control-selections": [{"include-controls": [{"control-id": cid} for cid in controls]}]},
                "observations": observations, "findings": findings,
            }],
        }
    }


def export_spdx_3_0_1(workspace_root: Path) -> dict[str, Any]:
    """Emit schema-valid SPDX 3.0.1 JSON-LD AI-SBOM from observed workspace dependencies."""
    ws = Path(workspace_root).resolve()
    now = _utc_now()
    project_name = re.sub(r"[^A-Za-z0-9._-]+", "-", ws.name or "workspace").strip("-") or "workspace"
    scan = _safe_scan(ws)
    ai_sdks = sorted({str(x).strip().lower() for x in (scan.get("detected_ai_sdks") or []) if str(x).strip()})

    ns = f"https://compliahead.org/spdx/{project_name}"
    ci_id = "_:creationinfo"
    tool_id = f"{ns}/tool/compliahead"
    doc_id = f"{ns}/document"
    root_pkg_id = f"{ns}/package/root"

    graph: list[dict[str, Any]] = [
        {"@id": ci_id, "type": "CreationInfo", "specVersion": SPDX_VERSION, "created": now, "createdBy": [tool_id]},
        {"type": "Tool", "spdxId": tool_id, "creationInfo": ci_id, "name": "CompliAhead"},
        {"type": "SpdxDocument", "spdxId": doc_id, "creationInfo": ci_id, "name": f"{project_name}-ai-sbom",
         "profileConformance": ["core", "software", "ai"], "rootElement": [root_pkg_id],
         "comment": "Conformity: NOT CLAIMED. Derived from local static signals."},
        {"type": "software_Package", "spdxId": root_pkg_id, "creationInfo": ci_id, "name": project_name, "software_packageVersion": EXPORTER_VERSION},
    ]

    seen_slugs: set[str] = set()
    for sdk in ai_sdks:
        safe_sdk = re.sub(r"[^A-Za-z0-9._-]+", "-", sdk).strip("-") or "sdk"
        if safe_sdk in seen_slugs:
            safe_sdk = f"{safe_sdk}-{hashlib.sha256(sdk.encode('utf-8')).hexdigest()[:8]}"
        seen_slugs.add(safe_sdk)
        sdk_id = f"{ns}/ai-package/{safe_sdk}"
        graph.append({"type": "ai_AIPackage", "spdxId": sdk_id, "creationInfo": ci_id, "name": sdk, "software_packageVersion": "observed-unpinned"})
        graph.append({"type": "Relationship", "spdxId": f"{ns}/relationship/depends-on-{safe_sdk}", "creationInfo": ci_id,
                      "relationshipType": "dependsOn", "from": root_pkg_id, "to": [sdk_id]})

    from shields.oss_license_inventory import scan_oss_license_inventory
    seen_pkg_ids: set[str] = set()
    for pkg in scan_oss_license_inventory(ws).get("packages") or []:
        p_raw = str(pkg.get("name") or "pkg")
        p_ver = str(pkg.get("version") or "unpinned")
        p_slug = re.sub(r"[^A-Za-z0-9._-]+", "-", p_raw).strip("-") or "pkg"
        h_src = f"{pkg.get('ecosystem', '')}|{p_raw}|{p_ver}|{pkg.get('path', '')}"
        p_key = f"{p_slug}-{hashlib.sha256(h_src.encode('utf-8')).hexdigest()[:8]}"
        if p_key in seen_pkg_ids:
            p_key = f"{p_key}-{len(seen_pkg_ids)}"
        seen_pkg_ids.add(p_key)
        pkg_id = f"{ns}/software-package/{p_key}"
        raw_decl = str(pkg.get("declared_license") or pkg.get("detected_license") or "").strip()
        declared = raw_decl if (raw_decl and raw_decl.isascii() and "all rights reserved" not in raw_decl.lower() and not raw_decl.lower().startswith("see license in ")) else "NOASSERTION"
        concluded = str(pkg.get("elected_license") or "NOASSERTION") if (not pkg.get("conflicts") and pkg.get("state") in ("PERMISSIVE_ATTRIBUTION", "WEAK_COPYLEFT_REVIEW")) else "NOASSERTION"
        holders = pkg.get("copyright_holders") or []
        copyright_txt = "; ".join(str(h) for h in holders) if holders else "NOASSERTION"
        node: dict[str, Any] = {
            "type": "software_Package", "spdxId": pkg_id, "creationInfo": ci_id,
            "name": p_raw, "software_packageVersion": p_ver,
            "software_copyrightText": copyright_txt,
            "simplelicensing_licenseExpression": declared,
            "hasDeclaredLicense": declared, "hasConcludedLicense": concluded,
        }
        if pkg.get("review_required") or pkg.get("conflicts"):
            node["comment"] = "NEEDS_HUMAN_OR_COUNSEL_REVIEW. Conformity: NOT CLAIMED."
        graph.append(node)
        graph.append({"type": "Relationship", "spdxId": f"{ns}/relationship/oss-{p_key}", "creationInfo": ci_id,
                      "relationshipType": "dependsOn", "from": root_pkg_id, "to": [pkg_id]})

    return {"@context": SPDX_CONTEXT_URL, "@graph": graph}


def validate_oscal_1_1_2_structure(doc: dict[str, Any]) -> list[str]:
    """Return structural validation errors for an OSCAL 1.1.2 `assessment-results` document."""
    errs: list[str] = []
    ar = doc.get("assessment-results") if isinstance(doc, dict) else None
    if not isinstance(ar, dict):
        return ["MISSING_ASSESSMENT_RESULTS_ROOT"]
    if not _UUID_RE.fullmatch(str(ar.get("uuid", ""))):
        errs.append("INVALID_ROOT_UUID")
    meta = ar.get("metadata") if isinstance(ar.get("metadata"), dict) else {}
    if meta.get("oscal-version") != OSCAL_VERSION:
        errs.append("INVALID_OSCAL_VERSION")
    if not str(meta.get("title", "")).strip():
        errs.append("MISSING_METADATA_TITLE")
    if not _RFC3339_UTC_RE.fullmatch(str(meta.get("last-modified", ""))):
        errs.append("INVALID_LAST_MODIFIED_TIMESTAMP")
    imp = ar.get("import-ap") if isinstance(ar.get("import-ap"), dict) else {}
    if not str(imp.get("href", "")).strip():
        errs.append("MISSING_IMPORT_AP_HREF")
    results = ar.get("results")
    if not isinstance(results, list) or not results:
        errs.append("MISSING_RESULTS_LIST")
        return errs
    for idx, res in enumerate(results):
        r = res if isinstance(res, dict) else {}
        if not _UUID_RE.fullmatch(str(r.get("uuid", ""))):
            errs.append(f"INVALID_RESULT_UUID:{idx}")
        if not _RFC3339_UTC_RE.fullmatch(str(r.get("start", ""))):
            errs.append(f"INVALID_RESULT_START_TIMESTAMP:{idx}")
        rc = r.get("reviewed-controls") if isinstance(r.get("reviewed-controls"), dict) else {}
        if not isinstance(rc.get("control-selections"), list) or not rc.get("control-selections"):
            errs.append(f"MISSING_CONTROL_SELECTIONS:{idx}")
        for kind in ("observations", "findings"):
            entries = r.get(kind)
            if isinstance(entries, list):
                for j, item in enumerate(entries):
                    if not isinstance(item, dict) or not _UUID_RE.fullmatch(str(item.get("uuid", ""))):
                        errs.append(f"INVALID_{kind.upper()}_UUID:{idx}:{j}")
    return errs


def validate_spdx_3_0_1_structure(doc: dict[str, Any]) -> list[str]:
    """Return structural validation errors for an SPDX 3.0.1 JSON-LD document."""
    errs: list[str] = []
    if not isinstance(doc, dict) or doc.get("@context") != SPDX_CONTEXT_URL:
        return ["INVALID_SPDX_CONTEXT"]
    graph = doc.get("@graph")
    if not isinstance(graph, list) or not graph:
        return ["MISSING_SPDX_GRAPH"]
    ids: set[str] = set()
    ci_ids: set[str] = set()
    by_type: dict[str, list[dict[str, Any]]] = {}
    for node in graph:
        if not isinstance(node, dict):
            errs.append("NON_OBJECT_GRAPH_NODE")
            continue
        ntype = str(node.get("type", ""))
        by_type.setdefault(ntype, []).append(node)
        nid = node.get("@id") or node.get("spdxId")
        if isinstance(nid, str) and nid:
            if nid in ids:
                errs.append(f"DUPLICATE_SPDX_ID:{nid}")
            ids.add(nid)
            if ntype == "CreationInfo":
                ci_ids.add(nid)
    ci_nodes = by_type.get("CreationInfo", [])
    if not ci_nodes or ci_nodes[0].get("specVersion") != SPDX_VERSION:
        errs.append("INVALID_CREATION_INFO")
    doc_nodes = by_type.get("SpdxDocument", [])
    if not doc_nodes:
        errs.append("MISSING_SPDX_DOCUMENT")
    else:
        roots = doc_nodes[0].get("rootElement")
        if not isinstance(roots, list) or not roots or any(r not in ids for r in roots):
            errs.append("INVALID_ROOT_ELEMENT_REF")
    pkgs = by_type.get("software_Package", [])
    if not pkgs or any(not str(p.get("spdxId", "")) or not str(p.get("name", "")) for p in pkgs):
        errs.append("MISSING_SOFTWARE_PACKAGE")
    for node in graph:
        if not isinstance(node, dict):
            continue
        if node.get("type") != "CreationInfo" and node.get("creationInfo") not in ci_ids:
            errs.append("BROKEN_CREATION_INFO_REF")
        if node.get("type") == "Relationship":
            targets = node.get("to")
            if node.get("from") not in ids or not isinstance(targets, list) or not targets or any(t not in ids for t in targets):
                errs.append("BROKEN_RELATIONSHIP_REF")
    return errs


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = list(sys.argv[1:] if argv is None else argv)
    fmt = args[0] if args else "oscal-1.1.2"
    ws = Path(args[1] if len(args) > 1 else ".").resolve()
    doc = export_oscal_1_1_2(ws) if fmt == "oscal-1.1.2" else export_spdx_3_0_1(ws)
    sys.stdout.write(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    return 0


__all__ = [
    "OSCAL_VERSION",
    "SPDX_CONTEXT_URL",
    "SPDX_VERSION",
    "export_oscal_1_1_2",
    "export_spdx_3_0_1",
    "validate_oscal_1_1_2_structure",
    "validate_spdx_3_0_1_structure",
]

if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(main())
