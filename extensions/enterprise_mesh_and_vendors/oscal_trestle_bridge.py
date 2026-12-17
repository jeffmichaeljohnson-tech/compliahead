"""
Enterprise GRC bridge: OSCAL v1.1.2 assessment-results (Compliance-Trestle), OpenLineage run
events (Marquez) and SPDX 3.0.1 JSON-LD documents.

All builders are deterministic for identical inputs (UUIDv5 identifiers, caller-supplied times).
Outputs are drafts: they are not validated against the OSCAL, OpenLineage or SPDX 3.0.1 SHACL
schemas here. validate_with_trestle() runs the optional `compliance-trestle` model when installed.
Nothing is transmitted; build_marquez_request() returns a request plan for the caller to send.
"""

from __future__ import annotations

import hashlib
import importlib
import importlib.util
import json
import os
import re
import urllib.parse
import uuid
from pathlib import Path
from typing import Any

from extensions import require_enabled

_PACK = "extensions.enterprise_mesh_and_vendors"
_NS = uuid.uuid5(uuid.NAMESPACE_URL, "urn:nomos42:extensions:enterprise_mesh_and_vendors")

OPENLINEAGE_EVENT_TYPES: tuple[str, ...] = ("START", "RUNNING", "COMPLETE", "ABORT", "FAIL", "OTHER")
OPENLINEAGE_SCHEMA_URL = "https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/RunEvent"
SPDX3_CONTEXT = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
OSCAL_VERSION = "1.1.2"
_ISO_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\Z")


def _uuid(*parts: str) -> str:
    return str(uuid.uuid5(_NS, "|".join(parts)))


def _require_iso(value: str, field: str) -> str:
    if not _ISO_RE.fullmatch(value):
        raise ValueError(f"{field} must be an ISO-8601 UTC timestamp ending in 'Z'")
    return value


def build_oscal_assessment_results(
    title: str, findings: list[dict[str, Any]], published_iso: str, import_ap_href: str
) -> dict[str, Any]:
    """OSCAL assessment-results with one result; each finding needs id, title, description, target_id, satisfied."""
    require_enabled(_PACK)
    _require_iso(published_iso, "published_iso")
    oscal_findings = []
    for f in sorted(findings, key=lambda x: str(x["id"])):
        oscal_findings.append(
            {
                "uuid": _uuid("finding", title, str(f["id"])),
                "title": str(f["title"]),
                "description": str(f["description"]),
                "target": {
                    "type": "objective-id",
                    "target-id": str(f["target_id"]),
                    "status": {"state": "satisfied" if f.get("satisfied") is True else "not-satisfied"},
                },
            }
        )
    return {
        "assessment-results": {
            "uuid": _uuid("ar", title, published_iso),
            "metadata": {
                "title": title,
                "last-modified": published_iso,
                "version": "1.0.0",
                "oscal-version": OSCAL_VERSION,
            },
            "import-ap": {"href": import_ap_href},
            "results": [
                {
                    "uuid": _uuid("result", title, published_iso),
                    "title": title,
                    "description": "Findings exported from Nomos-42 audit JSON.",
                    "start": published_iso,
                    "reviewed-controls": {"control-selections": [{"include-all": {}}]},
                    "findings": oscal_findings,
                }
            ],
        }
    }


def validate_with_trestle(doc: dict[str, Any]) -> str:
    """Parse the document with the optional compliance-trestle OSCAL model; returns the parsed uuid."""
    require_enabled(_PACK)
    if importlib.util.find_spec("trestle") is None:
        raise ImportError("Optional dependency 'compliance-trestle' is not installed (pip install compliance-trestle).")
    mod = importlib.import_module("trestle.oscal.assessment_results")
    model_cls = getattr(mod, "AssessmentResults")
    body = doc["assessment-results"]
    parser = getattr(model_cls, "model_validate", None) or getattr(model_cls, "parse_obj")
    return str(parser(body).uuid)


def _dataset(ds: dict[str, Any]) -> dict[str, Any]:
    return {"namespace": str(ds["namespace"]), "name": str(ds["name"]), "facets": dict(ds.get("facets", {}))}


def build_openlineage_run_event(
    event_type: str,
    job_namespace: str,
    job_name: str,
    run_key: str,
    event_time_iso: str,
    producer: str,
    inputs: list[dict[str, Any]] | None = None,
    outputs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """OpenLineage 2-0-2 RunEvent; runId is UUIDv5 of (job_namespace, job_name, run_key)."""
    require_enabled(_PACK)
    if event_type not in OPENLINEAGE_EVENT_TYPES:
        raise ValueError(f"event_type must be one of {OPENLINEAGE_EVENT_TYPES}")
    _require_iso(event_time_iso, "event_time_iso")
    return {
        "eventType": event_type,
        "eventTime": event_time_iso,
        "run": {"runId": _uuid("run", job_namespace, job_name, run_key), "facets": {}},
        "job": {"namespace": job_namespace, "name": job_name, "facets": {}},
        "inputs": [_dataset(d) for d in (inputs or [])],
        "outputs": [_dataset(d) for d in (outputs or [])],
        "producer": producer,
        "schemaURL": OPENLINEAGE_SCHEMA_URL,
    }


def build_marquez_request(event: dict[str, Any], base_url: str) -> dict[str, Any]:
    """Request plan for Marquez POST /api/v1/lineage. Plaintext transport is accepted only for loopback hosts."""
    require_enabled(_PACK)
    parsed = urllib.parse.urlparse(base_url)
    host = (parsed.hostname or "").casefold()
    loopback = host in ("localhost", "127.0.0.1", "::1")
    if parsed.scheme != "https" and not (parsed.scheme == "http" and loopback):
        raise PermissionError("Marquez endpoint must use https unless it is a loopback host")
    body = json.dumps(event, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {
        "dry_run": True,
        "method": "POST",
        "url": base_url.rstrip("/") + "/api/v1/lineage",
        "headers": {"Content-Type": "application/json"},
        "body": body,
        "body_sha256": hashlib.sha256(body).hexdigest(),
    }


def write_events_jsonl(events: list[dict[str, Any]], path: str) -> str:
    """Append events as canonical JSON Lines to a local file; returns the SHA-256 of the appended bytes."""
    require_enabled(_PACK)
    p = Path(path)
    if p.is_symlink() or p.parent.is_symlink():
        raise PermissionError(f"RF-SEC-02_SYMLINK_FORBIDDEN: {path}")
    data = "".join(json.dumps(e, sort_keys=True, separators=(",", ":")) + "\n" for e in events).encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(p), flags, 0o600)
    with os.fdopen(fd, "ab") as fh:
        fh.write(data)
    return hashlib.sha256(data).hexdigest()


def build_spdx3_document(
    doc_name: str, files: list[tuple[str, str]], created_iso: str, tool_name: str = "nomos42-extensions"
) -> dict[str, Any]:
    """SPDX 3.0.1 JSON-LD with a Tool, one software_File per (path, sha256) and an SpdxDocument."""
    require_enabled(_PACK)
    _require_iso(created_iso, "created_iso")
    entries = sorted(files)
    for path, sha_hex in entries:
        if not re.fullmatch(r"[0-9a-f]{64}", sha_hex):
            raise ValueError(f"invalid sha256 for '{path}'")
    doc_digest = hashlib.sha256(json.dumps(entries).encode("utf-8")).hexdigest()[:32]
    base = f"urn:nomos42:spdx:{doc_digest}"
    tool_id = f"{base}#tool"
    graph: list[dict[str, Any]] = [
        {"type": "CreationInfo", "@id": "_:creationinfo", "specVersion": "3.0.1", "created": created_iso, "createdBy": [tool_id]},
        {"type": "Tool", "spdxId": tool_id, "name": tool_name, "creationInfo": "_:creationinfo"},
    ]
    file_ids: list[str] = []
    for idx, (path, sha_hex) in enumerate(entries):
        fid = f"{base}#file-{idx}"
        file_ids.append(fid)
        graph.append(
            {
                "type": "software_File",
                "spdxId": fid,
                "name": path,
                "creationInfo": "_:creationinfo",
                "verifiedUsing": [{"type": "Hash", "algorithm": "sha256", "hashValue": sha_hex}],
            }
        )
    graph.append(
        {
            "type": "SpdxDocument",
            "spdxId": f"{base}#document",
            "name": doc_name,
            "creationInfo": "_:creationinfo",
            "rootElement": file_ids,
            "element": [tool_id, *file_ids],
        }
    )
    return {"@context": SPDX3_CONTEXT, "@graph": graph}
