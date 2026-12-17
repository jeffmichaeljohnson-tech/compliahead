"""
C2PA 2.1-style manifest sidecar + OpenTimelineIO (OTIO) + ISCC (ISO 24138) provenance adapter.

Scope and limits:
- build_c2pa_sidecar() produces an UNSIGNED manifest draft (actions + hard-binding data hash).
  A conformant C2PA manifest requires COSE signing with an X.509 certificate by a C2PA SDK;
  this draft is input for that step, not a substitute. The digital source type is recorded as
  its IPTC vocabulary term; the signing SDK supplies the full vocabulary URI.
- build_otio_timeline() emits OTIO JSON (Timeline.1 / Stack.1 / Track.1 / Clip.2) with
  provenance metadata. If `opentimelineio` is installed, otio_roundtrip() checks it loads.
- iscc_code_with_sdk() uses the optional `iscc-sdk` package. engine/domains'
  compute_iscc_content_id() is a SHA-256 prefix, not an ISO 24138 code, and is not used here.
"""

from __future__ import annotations

import base64
import hashlib
import importlib
import importlib.util
import json
import os
import time
from pathlib import Path
from typing import Any

from extensions import require_enabled

_PACK = "extensions.creative_and_oem"

DIGITAL_SOURCE_TERMS: tuple[str, ...] = (
    "trainedAlgorithmicMedia",
    "compositeWithTrainedAlgorithmicMedia",
    "algorithmicMedia",
    "digitalCapture",
)


def _iso(epoch: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(epoch)))


def build_c2pa_sidecar(
    asset_bytes: bytes,
    asset_name: str,
    mime_type: str,
    created_epoch: int,
    digital_source_term: str = "trainedAlgorithmicMedia",
    claim_generator: str = "nomos42-extensions/0.1",
) -> dict[str, Any]:
    """Build an unsigned C2PA-style sidecar with c2pa.actions.v2 and c2pa.hash.data assertions."""
    require_enabled(_PACK)
    if digital_source_term not in DIGITAL_SOURCE_TERMS:
        raise ValueError(f"digital_source_term must be one of {DIGITAL_SOURCE_TERMS}")
    digest = hashlib.sha256(asset_bytes).digest()
    ai_involved = digital_source_term != "digitalCapture"
    return {
        "sidecar_status": "UNSIGNED_DRAFT",
        "claim_generator": claim_generator,
        "title": asset_name,
        "format": mime_type,
        "assertions": [
            {
                "label": "c2pa.actions.v2",
                "data": {
                    "actions": [
                        {
                            "action": "c2pa.created",
                            "when": _iso(created_epoch),
                            "digitalSourceType_iptc_term": digital_source_term,
                        }
                    ]
                },
            },
            {
                "label": "c2pa.hash.data",
                "data": {"alg": "sha256", "hash": base64.b64encode(digest).decode("ascii"), "exclusions": []},
            },
        ],
        "eu_ai_act_art_50_4": {"ai_generated_or_manipulated": ai_involved},
        "asset_sha256_hex": digest.hex(),
    }


def write_sidecar(sidecar: dict[str, Any], asset_path: Path) -> Path:
    """Write the sidecar next to the asset as '<asset>.c2pa.json' and return its path."""
    require_enabled(_PACK)
    ap = Path(asset_path)
    if ap.is_symlink() or ap.parent.is_symlink():
        raise PermissionError(f"RF-SEC-02_SYMLINK_FORBIDDEN: {asset_path}")
    out = ap.with_name(ap.name + ".c2pa.json")
    if out.is_symlink():
        raise PermissionError(f"RF-SEC-02_SYMLINK_FORBIDDEN: {out}")
    payload = (json.dumps(sidecar, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(out), flags, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(payload)
    return out


def c2pa_sdk_available() -> bool:
    """True when the optional `c2pa` Python SDK is importable (needed for signed manifests)."""
    return importlib.util.find_spec("c2pa") is not None


def iscc_code_with_sdk(asset_path: Path) -> str:
    """Return the ISO 24138 ISCC code for a file using the optional `iscc-sdk` package."""
    require_enabled(_PACK)
    if importlib.util.find_spec("iscc_sdk") is None:
        raise ImportError("Optional dependency 'iscc-sdk' is not installed (pip install iscc-sdk).")
    idk = importlib.import_module("iscc_sdk")
    result = idk.code_iscc(str(asset_path))
    code = getattr(result, "iscc", None) or (result.get("iscc") if isinstance(result, dict) else None)
    if not code:
        raise RuntimeError("iscc-sdk returned no 'iscc' field")
    return str(code)


def _rational(value: float, rate: float) -> dict[str, Any]:
    return {"OTIO_SCHEMA": "RationalTime.1", "rate": float(rate), "value": float(value)}


def _clip(spec: dict[str, Any]) -> dict[str, Any]:
    rate = float(spec.get("rate", 24.0))
    duration = int(spec["duration_frames"])
    if duration <= 0 or rate <= 0:
        raise ValueError("duration_frames and rate must be positive")
    sha = str(spec.get("sha256", ""))
    return {
        "OTIO_SCHEMA": "Clip.2",
        "name": str(spec["name"]),
        "metadata": {"nomos42": {"sha256": sha, "c2pa_sidecar": spec.get("c2pa_sidecar", "")}},
        "source_range": {
            "OTIO_SCHEMA": "TimeRange.1",
            "start_time": _rational(int(spec.get("start_frame", 0)), rate),
            "duration": _rational(duration, rate),
        },
        "effects": [],
        "markers": [],
        "enabled": True,
        "media_references": {
            "DEFAULT_MEDIA": {
                "OTIO_SCHEMA": "ExternalReference.1",
                "name": "",
                "target_url": str(spec["target_url"]),
                "available_range": None,
                "available_image_bounds": None,
                "metadata": {},
            }
        },
        "active_media_reference_key": "DEFAULT_MEDIA",
    }


def build_otio_timeline(name: str, clips: list[dict[str, Any]], provenance: dict[str, Any]) -> dict[str, Any]:
    """Build an OTIO JSON timeline with one video track and Nomos-42 provenance metadata."""
    require_enabled(_PACK)
    if not clips:
        raise ValueError("clips must not be empty")
    track = {
        "OTIO_SCHEMA": "Track.1",
        "name": "V1",
        "kind": "Video",
        "metadata": {},
        "source_range": None,
        "effects": [],
        "markers": [],
        "enabled": True,
        "children": [_clip(c) for c in clips],
    }
    return {
        "OTIO_SCHEMA": "Timeline.1",
        "name": name,
        "metadata": {"nomos42_provenance": dict(provenance)},
        "global_start_time": None,
        "tracks": {
            "OTIO_SCHEMA": "Stack.1",
            "name": "tracks",
            "metadata": {},
            "source_range": None,
            "effects": [],
            "markers": [],
            "enabled": True,
            "children": [track],
        },
    }


def otio_roundtrip(timeline_doc: dict[str, Any]) -> str:
    """Load the document with the optional `opentimelineio` package and return the parsed name."""
    require_enabled(_PACK)
    if importlib.util.find_spec("opentimelineio") is None:
        raise ImportError("Optional dependency 'opentimelineio' is not installed (pip install opentimelineio).")
    otio = importlib.import_module("opentimelineio")
    parsed = otio.adapters.read_from_string(json.dumps(timeline_doc), "otio_json")
    return str(parsed.name)
