"""
Nomos-42 Phase 6 Pillar 4: Creator SampleShield, USCO Human Authorship Cert & CFO Wire Guard.

Covers:
- F41: scan_remotion_and_comfy_workflow blocking bfl-nc-1.0 (Flux.1-dev), cc-by-nc-4.0, and
       suno-free-nc across Remotion TS/JS compositions and ComfyUI node graphs.
- F53: certify_usco_human_authorship computing human creative arrangement/selection/modification
       ratio over edit logs for US Copyright Office registration.
- F53: verify_cfo_anti_deepfake_wire_guard enforcing multi-party out-of-band cryptographic
       dual-quorum and live biometric challenge-response for executive wire instructions.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

inferred_anger_or_yelling: bool = False

COMFY_INSPECTED_CLASSES = frozenset({
    "checkpointloadersimple",
    "unetloader",
    "loraloader",
    "loraloadermodelonly",
    "loadaudio",
    "vhs_loadaudio",
    "stableaudiosampler",
    "musicgen",
    "audioldm",
    "sunoaudionode",
})

NC_ASSET_SIGNATURES: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (
        re.compile(r"(?<![A-Za-z0-9])(?:flux[\._\-]?1[\._\-]?dev|flux[\._\-]?dev|bfl[\._\-]?nc[\._\-]?1\.0)(?![A-Za-z0-9])", re.IGNORECASE),
        "bfl-nc-1.0",
        "Replace Flux.1-dev (bfl-nc-1.0) with Flux.1-schnell (Apache-2.0) or licensed Flux.1-pro commercial endpoint.",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9])(?:cc[\._\-]?by[\._\-]?nc(?:[\._\-]?4\.0)?|non[\._\-]?commercial[\._\-]?lora|stable[\._\-]?audio[\._\-]?open[\._\-]?nc)(?![A-Za-z0-9])", re.IGNORECASE),
        "cc-by-nc-4.0",
        "Remove CC-BY-NC-4.0 model/sample or acquire direct commercial synchronization/master license.",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9])(?:suno[\._\-]?free(?:[\._\-]?nc)?|suno[\._\-]?v\d+[\._\-]?free|udio[\._\-]?free[\._\-]?nc)(?![A-Za-z0-9])", re.IGNORECASE),
        "suno-free-nc",
        "Replace free-tier non-commercial AI music stem with paid commercial-tier generation or licensed track.",
    ),
)

HUMAN_CREATIVE_ACTIONS: dict[str, tuple[str, float]] = {
    "editorial_selection": ("selection", 1.2),
    "multi_take_curation": ("selection", 1.2),
    "timeline_arrangement": ("arrangement", 1.5),
    "spatial_layer_compositing": ("arrangement", 1.6),
    "keyframe_choreography": ("arrangement", 1.5),
    "manual_inpainting_mask": ("modification", 1.8),
    "rotoscope_or_paint_over": ("modification", 2.0),
    "manual_color_grade_lut": ("modification", 1.3),
    "human_stem_performance": ("modification", 2.0),
    "substantive_script_rewrite": ("modification", 1.7),
}

RAW_AI_GENERATION_ACTIONS: dict[str, float] = {
    "prompt_submission": 1.0,
    "seed_reroll": 1.0,
    "raw_ai_generation": 1.2,
    "txt2img_unmodified": 1.2,
    "txt2video_unmodified": 1.2,
    "auto_upscale": 0.8,
}


def _match_nc_signatures(text: str) -> list[tuple[str, str, str]]:
    hits: list[tuple[str, str, str]] = []
    for pat, lic_id, remed in NC_ASSET_SIGNATURES:
        m = pat.search(text)
        if m:
            hits.append((m.group(0), lic_id, remed))
    return hits


def scan_remotion_and_comfy_workflow(
    remotion_source: str = "",
    comfy_workflow: dict[str, Any] | str | None = None,
    commercial_render: bool = True,
) -> dict[str, Any]:
    """Inspect Remotion TS/JS props & ComfyUI node graphs for non-commercial AI licenses (F41)."""
    findings: list[dict[str, Any]] = []
    blocked_nodes: list[dict[str, str]] = []

    if remotion_source:
        for matched_tok, lic_id, remed in _match_nc_signatures(remotion_source):
            if commercial_render:
                blocked_nodes.append({"surface": "remotion_props", "identifier": matched_tok, "license": lic_id})
                findings.append({
                    "code": "F41_SAMPLESHIELD_REMOTION_NC_ASSET",
                    "severity": "CRITICAL",
                    "license": lic_id,
                    "message": f"Non-commercial AI asset/prop '{matched_tok}' ({lic_id}) blocked in commercial Remotion render.",
                    "remediation": remed,
                })

    wf_obj: dict[str, Any] = {}
    if isinstance(comfy_workflow, str) and comfy_workflow.strip():
        try:
            parsed_wf = json.loads(comfy_workflow)
            wf_obj = parsed_wf if isinstance(parsed_wf, dict) else {}
        except ValueError:
            if commercial_render:
                findings.append({
                    "code": "F41_SAMPLESHIELD_MALFORMED_COMFY_JSON",
                    "severity": "CRITICAL",
                    "license": "unparseable",
                    "message": "ComfyUI workflow JSON is malformed and cannot be cleared for commercial render.",
                    "remediation": "Provide valid UTF-8 JSON for ComfyUI node graph verification.",
                })
    elif isinstance(comfy_workflow, dict):
        wf_obj = comfy_workflow

    candidate_nodes: list[tuple[str, str, str]] = []
    if isinstance(wf_obj.get("nodes"), list):
        for node in wf_obj["nodes"]:
            if isinstance(node, dict):
                nid = str(node.get("id", "unknown"))
                ctype = str(node.get("type") or node.get("class_type") or "")
                payload_str = json.dumps(
                    {"widgets_values": node.get("widgets_values"), "inputs": node.get("inputs")}
                    if ("widgets_values" in node or "inputs" in node)
                    else node
                )
                candidate_nodes.append((nid, ctype, payload_str))
    else:
        for nid, node in wf_obj.items():
            if isinstance(node, dict) and ("class_type" in node or "inputs" in node or "widgets_values" in node):
                ctype = str(node.get("class_type") or node.get("type") or "")
                payload_str = json.dumps(
                    {"widgets_values": node.get("widgets_values"), "inputs": node.get("inputs")}
                    if ("widgets_values" in node or "inputs" in node)
                    else node
                )
                candidate_nodes.append((str(nid), ctype, payload_str))

    for nid, ctype, payload_str in candidate_nodes:
        ctype_cf = ctype.strip().casefold()
        is_loader_or_audio = ctype_cf in COMFY_INSPECTED_CLASSES or "audio" in ctype_cf or "loader" in ctype_cf
        if not is_loader_or_audio:
            continue
        for matched_tok, lic_id, remed in _match_nc_signatures(payload_str):
            if commercial_render:
                blocked_nodes.append({"node_id": nid, "class_type": ctype, "identifier": matched_tok, "license": lic_id})
                findings.append({
                    "code": "F41_SAMPLESHIELD_COMFY_NC_NODE",
                    "severity": "CRITICAL",
                    "node_id": nid,
                    "class_type": ctype,
                    "license": lic_id,
                    "message": f"ComfyUI node {nid} ({ctype}) loads '{matched_tok}' under non-commercial '{lic_id}'.",
                    "remediation": remed,
                })

    return {
        "allowed": len(findings) == 0,
        "commercial_render": commercial_render,
        "blocked_nodes": blocked_nodes,
        "findings": findings,
    }


def certify_usco_human_authorship(
    edit_log: list[dict[str, Any]],
    ai_material_disclaimed: bool = True,
    work_title: str = "Untitled Composite Work",
) -> dict[str, Any]:
    """Compute human creative control ratio over timeline/layer edit logs for USCO registration (F53)."""
    human_weighted = 0.0
    ai_weighted = 0.0
    human_steps = 0
    ai_steps = 0
    covered_dimensions: set[str] = set()
    disclaimed_ai_elements: list[str] = []
    claimable_human_contributions: list[str] = []

    for step in edit_log:
        action = str(step.get("action", "")).strip().lower()
        actor = str(step.get("actor", "human")).strip().lower()
        target = str(step.get("target_layer") or step.get("asset_id") or action)
        if action in HUMAN_CREATIVE_ACTIONS and actor == "human":
            dim, weight = HUMAN_CREATIVE_ACTIONS[action]
            raw_dur = step.get("duration_sec", 0.0)
            dur_sec = 0.0 if isinstance(raw_dur, bool) or not isinstance(raw_dur, (int, float)) else float(raw_dur)
            if not math.isfinite(dur_sec) or dur_sec < 0.0:
                dur_sec = 0.0
            dwell_bonus = min(0.5, dur_sec / 120.0)
            human_weighted += weight + dwell_bonus
            human_steps += 1
            covered_dimensions.add(dim)
            claimable_human_contributions.append(f"{dim}:{action}:{target}")
        else:
            w = RAW_AI_GENERATION_ACTIONS.get(action, 1.0)
            ai_weighted += w
            ai_steps += 1
            disclaimed_ai_elements.append(f"ai:{action}:{target}")

    total_weighted = human_weighted + ai_weighted
    control_ratio = (human_weighted / total_weighted) if total_weighted > 0.0 else 0.0
    sufficient_human_expression = (
        human_steps >= 2
        and len(covered_dimensions) >= 2
        and control_ratio >= 0.35
    )
    registrable = sufficient_human_expression and (ai_steps == 0 or ai_material_disclaimed)

    findings: list[dict[str, str]] = []
    if not sufficient_human_expression:
        findings.append({
            "code": "F53_USCO_INSUFFICIENT_HUMAN_AUTHORSHIP",
            "severity": "HIGH",
            "message": (
                f"Human creative control ratio ({control_ratio:.3f}, dimensions={sorted(covered_dimensions)}) "
                "is insufficient; mere prompting or seed re-rolling is unregistrable under USCO guidance."
            ),
        })
    if ai_steps > 0 and not ai_material_disclaimed:
        findings.append({
            "code": "F53_USCO_UNDISCLAIMED_AI_MATERIAL",
            "severity": "HIGH",
            "message": "USCO registration requires explicit disclosure and disclaimer of AI-generated sub-components.",
        })

    cert_payload = {
        "work_title": work_title,
        "registrable_human_authorship": registrable,
        "human_creative_control_ratio": round(control_ratio, 4),
        "human_dimensions_verified": sorted(covered_dimensions),
        "claimable_human_contributions": claimable_human_contributions,
        "material_excluded_ai_elements": disclaimed_ai_elements,
    }
    cert_hash = hashlib.sha256(json.dumps(cert_payload, sort_keys=True).encode("utf-8")).hexdigest()
    return {
        **cert_payload,
        "certificate_sha256": cert_hash if registrable else "",
        "findings": findings,
    }


def verify_cfo_anti_deepfake_wire_guard(wire_request: dict[str, Any]) -> dict[str, Any]:
    """Enforce out-of-band cryptographic dual-quorum + live biometric liveness challenge on wire requests (F53)."""
    findings: list[dict[str, str]] = []
    origin_channel = str(wire_request.get("origin_channel", "")).strip().lower()
    requester_id = str(wire_request.get("requester_id", "")).strip()
    urgency_bypass = bool(
        wire_request.get("confidential_executive_override") or wire_request.get("bypass_dual_quorum")
    )

    if origin_channel in ("zoom_video", "teams_video", "phone_voice", "voicemail", "chat_voice_note"):
        findings.append({
            "code": "F53_REALTIME_VOICE_VIDEO_UNTRUSTED_ORIGIN",
            "severity": "INFO",
            "message": f"Origin channel '{origin_channel}' treated as zero-trust untrusted media under deepfake policy.",
        })

    if urgency_bypass:
        findings.append({
            "code": "F53_SOCIAL_ENGINEERING_OVERRIDE_BLOCKED",
            "severity": "CRITICAL",
            "message": "Executive secrecy or urgency override cannot bypass multi-party cryptographic wire quorum.",
        })

    verified_signers: set[str] = set()
    for appr in wire_request.get("approvals", []):
        if not isinstance(appr, dict):
            continue
        sid = str(appr.get("signer_id", "")).strip()
        oob = str(appr.get("channel_type", "")).strip().lower() == "out_of_band_hardware_webauthn"
        hw_ok = appr.get("hardware_key_attested") is True
        sig = str(appr.get("cryptographic_signature", "")).strip()
        raw_dwell = appr.get("human_dwell_ms", 0.0)
        if isinstance(raw_dwell, bool) or not isinstance(raw_dwell, (int, float)):
            dwell_ok = False
        else:
            dwell_val = float(raw_dwell)
            dwell_ok = math.isfinite(dwell_val) and dwell_val >= 1500.0
        if sid and sid != requester_id and oob and hw_ok and len(sig) >= 16 and dwell_ok:
            verified_signers.add(sid)

    if len(verified_signers) < 2:
        findings.append({
            "code": "F53_WIRE_DUAL_QUORUM_MISSING",
            "severity": "CRITICAL",
            "message": f"Out-of-band hardware WebAuthn dual-quorum requires >=2 distinct non-requester signers (found {len(verified_signers)}).",
        })

    bio = wire_request.get("live_biometric_challenge") or {}
    nonce_ok = bio.get("nonce_matched") is True
    raw_live = bio.get("liveness_score", 0.0)
    raw_lat = bio.get("challenge_latency_ms", 99_999.0)
    if (
        isinstance(raw_live, bool)
        or not isinstance(raw_live, (int, float))
        or isinstance(raw_lat, bool)
        or not isinstance(raw_lat, (int, float))
    ):
        liveness = 0.0
        latency_ms = 99_999.0
        bio_finite = False
    else:
        liveness = float(raw_live)
        latency_ms = float(raw_lat)
        bio_finite = math.isfinite(liveness) and math.isfinite(latency_ms)
    if not (bio_finite and nonce_ok and liveness >= 0.90 and 0.0 <= latency_ms <= 15_000.0):
        findings.append({
            "code": "F53_LIVE_BIOMETRIC_CHALLENGE_FAILED",
            "severity": "CRITICAL",
            "message": f"Live cryptographic-nonce biometric challenge failed (nonce={nonce_ok}, liveness={liveness}, latency_ms={latency_ms}).",
        })

    blocking = [f for f in findings if f["severity"] in ("HIGH", "CRITICAL")]
    return {
        "authorized": len(blocking) == 0,
        "verified_quorum_count": len(verified_signers),
        "verified_signers": sorted(verified_signers),
        "guard_decision_code": "WIRE_AUTHORIZED_DUAL_QUORUM" if not blocking else blocking[0]["code"],
        "findings": findings,
    }
