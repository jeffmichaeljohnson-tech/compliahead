"""
Nomos-42 Phase 6 Pillar 4: NLE Timeline Hotswapping, Billing Time-Travel & Shadow Correlation (F46, F47, F49).
"""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import json
import math
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from shields.media_fingerprints import (
    AI_ENDPOINT_SNI_SUFFIXES,
    NON_COMMERCIAL_LICENSES,
    PrivacyFirewallFilter,
)

inferred_anger_or_yelling: bool = False


def hotswap_nle_timeline_assets(
    timeline_content: str,
    license_registry: dict[str, dict[str, Any]],
    timeline_format: str = "auto",
) -> dict[str, Any]:
    """Hot-swap non-commercial AI assets in CapCut draft_content.json or Final Cut .fcpxml preserving frame timings (F46)."""
    fmt = timeline_format.strip().lower()
    if fmt == "auto":
        fmt = "fcpxml" if timeline_content.lstrip().startswith("<") else "capcut_json"

    flagged: list[dict[str, str]] = []
    preserved_timings: list[dict[str, Any]] = []

    def _lookup_entry(path_str: str) -> dict[str, Any] | None:
        return license_registry.get(path_str) or license_registry.get(Path(path_str).name)

    if fmt == "capcut_json":
        data = json.loads(timeline_content)
        patched = copy.deepcopy(data)
        mats = patched.get("materials", {})
        for bucket in ("videos", "audios"):
            for item in mats.get(bucket, []):
                old_p = str(item.get("path", ""))
                entry = _lookup_entry(old_p)
                lic = str((entry or {}).get("license") or item.get("license") or "").lower()
                if lic in NON_COMMERCIAL_LICENSES:
                    repl = str((entry or {}).get("commercial_replacement_path") or old_p)
                    item["path"] = repl
                    item["license"] = "commercial-upgraded"
                    flagged.append({"original_path": old_p, "license": lic, "replacement_path": repl})
        for trk in patched.get("tracks", []):
            for seg in trk.get("segments", []):
                preserved_timings.append({
                    "segment_id": seg.get("id", ""),
                    "target_timerange": copy.deepcopy(seg.get("target_timerange")),
                    "source_timerange": copy.deepcopy(seg.get("source_timerange")),
                })
        return {
            "format": "capcut_json",
            "swapped_count": len(flagged),
            "flagged_assets": flagged,
            "preserved_timings": preserved_timings,
            "updated_content": json.dumps(patched, indent=2),
        }

    if fmt == "fcpxml":
        upper_xml = timeline_content.upper()
        if "<!ENTITY" in upper_xml or ("<!DOCTYPE" in upper_xml and "[" in upper_xml):
            raise ValueError("XML entity / internal DTD subset prohibited in FCPXML (Billion Laughs protection)")
        root = ET.fromstring(timeline_content)
        for elem in root.iter():
            if elem.tag in ("media-rep", "asset"):
                src = elem.attrib.get("src", "")
                if not src:
                    continue
                entry = _lookup_entry(src)
                lic = str((entry or {}).get("license") or elem.attrib.get("license", "")).lower()
                if lic in NON_COMMERCIAL_LICENSES:
                    repl = str((entry or {}).get("commercial_replacement_path") or src)
                    elem.set("src", repl)
                    flagged.append({"original_path": src, "license": lic, "replacement_path": repl})
            elif elem.tag == "asset-clip":
                preserved_timings.append({
                    "ref": elem.attrib.get("ref", ""),
                    "offset": elem.attrib.get("offset", ""),
                    "start": elem.attrib.get("start", ""),
                    "duration": elem.attrib.get("duration", ""),
                })
        return {
            "format": "fcpxml",
            "swapped_count": len(flagged),
            "flagged_assets": flagged,
            "preserved_timings": preserved_timings,
            "updated_content": ET.tostring(root, encoding="unicode"),
        }

    raise ValueError(f"Unsupported timeline_format: {timeline_format}")


def _to_epoch(val: Any) -> float:
    if isinstance(val, bool):
        raise TypeError("Timestamp must not be bool")
    if isinstance(val, (int, float)):
        ts = float(val)
        if not math.isfinite(ts):
            raise ValueError("Timestamp must be finite")
        return ts
    s = str(val).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    return dt.datetime.fromisoformat(s).timestamp()


def verify_subscription_time_travel(asset_event: dict[str, Any], invoices: list[dict[str, Any]]) -> dict[str, Any]:
    """Block retroactive commercial laundering of free-tier generations & emit Structure-Locked Upgrade spec (F47, F49)."""
    vendor = str(asset_event.get("vendor", "")).strip().casefold()
    created_ts = _to_epoch(asset_event["created_at"])
    covering_invoice: dict[str, Any] | None = None
    latest_active_invoice: dict[str, Any] | None = None
    latest_period_end = -float("inf")

    for inv in invoices:
        if str(inv.get("vendor", "")).strip().casefold() != vendor:
            continue
        if not (inv.get("paid", False) is True and inv.get("commercial_rights", False) is True):
            continue
        p_start = _to_epoch(inv["period_start"])
        p_end = _to_epoch(inv["period_end"])
        if p_end > latest_period_end:
            latest_period_end = p_end
            latest_active_invoice = inv
        if p_start <= created_ts <= p_end:
            covering_invoice = inv
            break

    if covering_invoice is not None:
        return {
            "allowed_for_commercial": True,
            "matched_invoice_id": covering_invoice.get("invoice_id", ""),
            "violation_code": "",
            "structure_locked_rerender_spec": None,
        }

    rerender_spec = {
        "rerender_mode": "STRUCTURE_LOCKED_COMMERCIAL_REGENERATION",
        "vendor": vendor,
        "preserve_seed": asset_event.get("seed", 0),
        "structure_conditioning_hash": asset_event.get("structure_hash") or hashlib.sha256(str(asset_event.get("asset_id", "")).encode("utf-8")).hexdigest()[:16],
        "duration_sec": asset_event.get("duration_sec", 0.0),
        "aspect_ratio": asset_event.get("aspect_ratio", "16:9"),
        "tempo_bpm": asset_event.get("tempo_bpm"),
        "bind_active_commercial_invoice_id": (latest_active_invoice or {}).get("invoice_id", "REQUIRES_PAID_COMMERCIAL_PLAN"),
    }
    return {
        "allowed_for_commercial": False,
        "matched_invoice_id": "",
        "violation_code": "F47_RETROACTIVE_SUBSCRIPTION_LAUNDERING_BLOCKED",
        "structure_locked_rerender_spec": rerender_spec,
    }


def correlate_shadow_planes(plane_events: dict[str, Any], firewall: PrivacyFirewallFilter | None = None) -> dict[str, Any]:
    """Correlate Browser MSE/Canvas, TLS SNI, Frame.io/AirDrop, OBS capture, and Social Pre-Publish planes."""
    fw = firewall or PrivacyFirewallFilter("nomos42-default-workspace-salt")
    findings: list[dict[str, str]] = []
    sanitized_lineage = [r for ev in plane_events.get("raw_events", []) if (r := fw.filter_event(ev)) is not None]

    for sni in plane_events.get("tls_sni_sightings", []):
        host = str(sni.get("sni_host", "")).casefold()
        if any(host == suf or host.endswith("." + suf) for suf in AI_ENDPOINT_SNI_SUFFIXES) and not sni.get("declared_in_manifest", False):
            findings.append({"plane": "TLS_SNI_CORRELATOR", "code": "UNDECLARED_AI_SNI_SESSION", "detail": host})

    for dl in plane_events.get("browser_mse_canvas_downloads", []):
        if str(dl.get("license", "")).lower() in NON_COMMERCIAL_LICENSES:
            findings.append({"plane": "BROWSER_MSE_CANVAS", "code": "NC_BLOB_CAPTURE_DETECTED", "detail": str(dl.get("origin", ""))})

    for drop in plane_events.get("team_handoffs", []):
        if not (drop.get("c2pa_verified") or drop.get("commercial_invoice_id")):
            findings.append({"plane": "TEAM_HANDOFF_PROVENANCE", "code": "UNVERIFIED_AIRDROP_OR_FRAMEIO_ASSET", "detail": str(drop.get("channel", "handoff"))})

    for obs in plane_events.get("obs_window_captures", []):
        wtitle = str(obs.get("captured_window_title", "")).casefold()
        if any(v.split(".")[0] in wtitle for v in AI_ENDPOINT_SNI_SUFFIXES) and obs.get("source_tier") == "free":
            findings.append({"plane": "OBS_WINDOW_BINDER", "code": "OBS_SCREEN_CAPTURE_PROVENANCE_EVASION", "detail": wtitle})

    pub = plane_events.get("social_prepublish")
    publish_allowed = True
    if isinstance(pub, dict) and pub.get("target_visibility") in ("public", "monetized"):
        if findings or not pub.get("synthetic_disclosure_enabled", False) or pub.get("has_nc_taint", False):
            publish_allowed = False
            findings.append({"plane": "SOCIAL_PREPUBLISH_GATE", "code": "PUBLIC_PUBLISH_BLOCKED", "detail": str(pub.get("platform", "social"))})

    return {
        "publish_allowed": publish_allowed and len(findings) == 0,
        "findings": findings,
        "sanitized_lineage_records": sanitized_lineage,
        "dropped_private_events": fw.dropped_private_events,
    }
