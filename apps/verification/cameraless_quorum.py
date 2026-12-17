"""
Camera-Less Human Quorum (`apps/verification/cameraless_quorum.py`).

For devices with no usable camera: a hardware WebAuthn ES256 assertion, plus a microphone RMS energy series, plus
either a Security Orb trace or a signed companion receipt. RMS and orb values are client-reported. The verdict
says which signals were checked and states that no face, lip-sync or transcript liveness was measured.
"""

from __future__ import annotations

import hashlib
import math
from typing import Any

from apps.verification.companion_receipt_verifier import verify_companion_receipt
from apps.verification.liveness_signals import _detect_rejected_mode, pearson_correlation, verify_visual_screen_chroma_liveness
from apps.verification.webauthn_crypto import GuardianKeyStore, verify_webauthn_es256_assertion

inferred_anger_or_yelling: bool = False

LIVENESS_PATH_CAMERALESS = "CAMERALESS"
MIN_RMS_SAMPLES = 8
MAX_RMS_SAMPLES = 512
MIN_RMS_STDDEV = 0.005
MIN_ORB_CORRELATION = 0.80
CLAIMS_NOT_MEASURED: dict[str, bool] = {
    "face_liveness_measured": False,
    "lip_sync_measured": False,
    "spoken_phrase_recognized": False,
}


def _refuse(gate: str, reason: str, **extra: Any) -> dict[str, Any]:
    return {"quorum_verified": False, "failed_gate": gate, "reason": reason, "liveness_tier": LIVENESS_PATH_CAMERALESS, **CLAIMS_NOT_MEASURED, **extra}


def verify_rms_energy(audio: Any) -> dict[str, Any]:
    """Check a finite, bounded, non-flat microphone energy series. It carries no speech content."""
    if not isinstance(audio, dict):
        return {"verified": False, "reason": "RMS_EVIDENCE_REQUIRED"}
    rejected = _detect_rejected_mode(audio)
    if rejected:
        return {"verified": False, "reason": rejected}
    series = audio.get("audio_rms_series")
    if not isinstance(series, list) or not MIN_RMS_SAMPLES <= len(series) <= MAX_RMS_SAMPLES:
        return {"verified": False, "reason": "RMS_SERIES_LENGTH_INVALID"}
    values: list[float] = []
    for item in series:
        if isinstance(item, bool) or not isinstance(item, (int, float)) or not math.isfinite(item) or not 0.0 <= item <= 1.0:
            return {"verified": False, "reason": "RMS_VALUE_OUT_OF_RANGE"}
        values.append(float(item))
    mean = sum(values) / len(values)
    stddev = math.sqrt(sum((v - mean) ** 2 for v in values) / len(values))
    if stddev < MIN_RMS_STDDEV:
        return {"verified": False, "reason": "RMS_SERIES_FLAT"}
    return {"verified": True, "modality": "CLIENT_REPORTED_MICROPHONE_RMS_ENERGY", "samples": len(values), "stddev": round(stddev, 5), "client_reported": True}


def verify_orb_trace(track: Any, expected: Any) -> dict[str, Any]:
    """Correlate a pointer trace against the server-issued orb trajectory on both axes."""
    if not isinstance(track, list) or not isinstance(expected, list) or len(track) != len(expected) or not expected:
        return {"verified": False, "reason": "ORB_TRACE_LENGTH_INVALID"}
    try:
        obs_x, obs_y = [float(p["x"]) for p in track], [float(p["y"]) for p in track]
        exp_x, exp_y = [float(p["x"]) for p in expected], [float(p["y"]) for p in expected]
    except (KeyError, TypeError, ValueError):
        return {"verified": False, "reason": "ORB_TRACE_MALFORMED"}
    if not all(math.isfinite(v) for v in obs_x + obs_y):
        return {"verified": False, "reason": "ORB_TRACE_MALFORMED"}
    rx, ry = pearson_correlation(exp_x, obs_x), pearson_correlation(exp_y, obs_y)
    if rx < MIN_ORB_CORRELATION or ry < MIN_ORB_CORRELATION:
        return {"verified": False, "reason": f"ORB_TRACE_MISMATCH:rx={rx:.3f},ry={ry:.3f}"}
    return {"verified": True, "modality": "CLIENT_REPORTED_SECURITY_ORB_TRACE", "rx": round(rx, 3), "ry": round(ry, 3), "client_reported": True}


def verify_cameraless_quorum(
    submission: dict[str, Any],
    challenge: dict[str, Any],
    expected_rp_id: str,
    expected_origin: str,
    guardian_store: GuardianKeyStore,
    server_elapsed_ms: float,
) -> dict[str, Any]:
    """Require hardware WebAuthn, server dwell, RMS energy, and an orb trace or signed companion receipt."""
    min_dwell = float(challenge.get("min_dwell_ms", 1500.0))
    if not math.isfinite(server_elapsed_ms) or server_elapsed_ms < min_dwell:
        return _refuse("COGNITIVE_DWELL_GATE", f"SERVER_DWELL_BELOW_MINIMUM:{server_elapsed_ms:.1f}<{min_dwell}ms")

    telemetry = submission.get("client_telemetry") if isinstance(submission.get("client_telemetry"), dict) else None
    webauthn = verify_webauthn_es256_assertion(
        assertion=submission.get("webauthn_assertion") or {},
        expected_challenge_b64url=str(challenge.get("challenge_b64url", "")),
        expected_rp_id=expected_rp_id,
        expected_origin=expected_origin,
        guardian_store=guardian_store,
        client_telemetry=telemetry,
    )
    if webauthn.get("verified") is not True:
        return _refuse("HARDWARE_WEBAUTHN_REQUIRED", str(webauthn.get("reason") or "HARDWARE_WEBAUTHN_REQUIRED"), webauthn=webauthn)

    rms = verify_rms_energy(submission.get("audio_evidence"))
    if not rms["verified"]:
        return _refuse("RMS_ENERGY_GATE", rms["reason"], webauthn=webauthn, audio=rms)

    orb = verify_orb_trace(submission.get("observed_orb_track"), challenge.get("orb_trajectory"))
    receipt_input = submission.get("companion_receipt")
    receipt = (
        verify_companion_receipt(receipt_input, challenge, guardian_store, server_elapsed_ms)
        if isinstance(receipt_input, dict)
        else {"receipt_verified": False, "reason": "NOT_PROVIDED"}
    )
    if not orb["verified"] and not receipt["receipt_verified"]:
        return _refuse("ORB_OR_COMPANION_RECEIPT_GATE", f"orb={orb['reason']};receipt={receipt['reason']}", webauthn=webauthn, audio=rms, orb=orb, companion_receipt=receipt)

    visual_input = submission.get("visual_evidence")
    visual = (
        verify_visual_screen_chroma_liveness(visual_input, challenge.get("chroma_sequence", ()), None)
        if isinstance(visual_input, dict)
        else {"verified": False, "reason": "NOT_PROVIDED"}
    )
    modalities = ["HARDWARE_FINGERPRINT_WEBAUTHN_ES256_UV1", rms["modality"]]
    modalities += [orb["modality"]] if orb["verified"] else []
    modalities += ["SIGNED_COMPANION_RECEIPT"] if receipt["receipt_verified"] else []
    dwell = min(float(submission.get("human_dwell_ms") or server_elapsed_ms), server_elapsed_ms)
    digest_input = f"{challenge.get('challenge_digest_sha256')}|{webauthn.get('credential_id')}|{'+'.join(modalities)}|{dwell:.1f}"
    return {
        "quorum_verified": True,
        "liveness_tier": LIVENESS_PATH_CAMERALESS,
        "modalities_verified": modalities,
        "human_dwell_ms": round(dwell, 1),
        "quorum_receipt_sha256": hashlib.sha256(digest_input.encode("utf-8")).hexdigest(),
        "webauthn": webauthn,
        "audio": rms,
        "orb": orb,
        "companion_receipt": receipt,
        "visual_additional_non_gating": visual,
        **CLAIMS_NOT_MEASURED,
    }


__all__ = ["CLAIMS_NOT_MEASURED", "LIVENESS_PATH_CAMERALESS", "verify_cameraless_quorum", "verify_orb_trace", "verify_rms_energy"]
