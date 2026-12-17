#!/opt/homebrew/bin/python3 -I
"""
CompliAhead Multi-Modal Biometric Quorum Engine (`apps/verification/biometric_quorum_engine.py`).
Combines:
1. Hardware Fingerprint / Passkey (`WebAuthn ES256 UV=1` via `webauthn_crypto`)
2. Visual Liveness: Virtual-Camera Blocklist (`OBS`/ManyCam/Simulated/Headless) + 3-Frame Screen-Chroma
   Photometric Reflection Verifier + Continuous 2D Spatial-Temporal Security Orb
3. Physical Gesture Liveness (`WINK_LEFT_EYE`, `THUMBS_UP`, `NOD_HEAD_TWICE`, or Clamshell `AirPods` 100Hz IMU)
   OR Spoken Intent Phrase + Lip-Sync Acoustic-Visual Correlation ($r >= 0.75$)
"""

from __future__ import annotations

import hashlib
import math
import secrets
from dataclasses import dataclass
from typing import Any

from apps.verification.liveness_signals import (
    CHROMA_PALETTE,
    GESTURE_CHALLENGES,
    SPOKEN_WORDS_POOL,
    VIRTUAL_CAMERA_BLOCKLIST,
    VIRTUAL_CAMERA_KEYWORDS,
    pearson_correlation,
    verify_physical_gesture_liveness,
    verify_spoken_intent_lipsync,
    verify_visual_screen_chroma_liveness,
)
from apps.verification.webauthn_crypto import (
    GuardianKeyStore,
    b64url_encode,
    reject_virtual_authenticator,
    verify_webauthn_es256_assertion,
)

inferred_anger_or_yelling: bool = False


@dataclass(frozen=True)
class QuorumVerificationContract:
    quorum_verified: bool
    failed_gate: str = ""
    reason: str = ""
    modalities_verified: tuple[str, ...] = ()
    human_dwell_ms: float = 0.0
    quorum_receipt_sha256: str = ""
    webauthn: dict[str, Any] | None = None
    visual: dict[str, Any] | None = None
    gesture: dict[str, Any] | None = None
    audio: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        if not self.quorum_verified:
            out: dict[str, Any] = {
                "quorum_verified": False,
                "failed_gate": self.failed_gate,
                "reason": self.reason,
            }
            if self.webauthn is not None:
                out["webauthn"] = self.webauthn
            if self.visual is not None:
                out["visual"] = self.visual
            if self.gesture is not None:
                out["gesture"] = self.gesture
            if self.audio is not None:
                out["audio"] = self.audio
            return out
        return {
            "quorum_verified": True,
            "modalities_verified": list(self.modalities_verified),
            "human_dwell_ms": self.human_dwell_ms,
            "quorum_receipt_sha256": self.quorum_receipt_sha256,
            "webauthn": self.webauthn,
            "visual": self.visual,
            "gesture": self.gesture,
            "audio": self.audio,
        }


def generate_multimodal_challenge(
    semantic_target: str,
    ticket_id: str = "",
    *,
    randomize_chroma: bool = False,
    enforce_gesture_prompt: bool = False,
) -> dict[str, Any]:
    """Generate cryptographically bound multi-modal human verification challenge."""
    nonce_bytes = secrets.token_bytes(32)
    challenge_b64 = b64url_encode(nonce_bytes)
    words = [secrets.choice(SPOKEN_WORDS_POOL) for _ in range(3)]
    spoken_phrase = f"Approve {semantic_target} {' '.join(words)}"
    chroma_seq = list(CHROMA_PALETTE)
    if randomize_chroma:
        for i in range(len(chroma_seq) - 1, 0, -1):
            j = secrets.randbelow(i + 1)
            chroma_seq[i], chroma_seq[j] = chroma_seq[j], chroma_seq[i]
    orb_trajectory = [
        {
            "t_ms": idx * 200,
            "x": round(0.5 + 0.35 * math.cos(idx * 0.7 + (nonce_bytes[idx % 32] / 255.0)), 4),
            "y": round(0.5 + 0.35 * math.sin(idx * 0.9 + (nonce_bytes[(idx + 7) % 32] / 255.0)), 4),
        }
        for idx in range(8)
    ]
    # The portal screen shows `confirm_code`; a companion sees only the shuffled candidates and the person picks the match.
    confirm_code = 10 + secrets.randbelow(90)
    candidates = [confirm_code]
    while len(candidates) < 3:
        other = 10 + secrets.randbelow(90)
        if other not in candidates:
            candidates.insert(secrets.randbelow(len(candidates) + 1), other)
    out: dict[str, Any] = {
        "ticket_id": ticket_id,
        "confirm_code": confirm_code,
        "confirm_candidates": candidates,
        "semantic_target": semantic_target,
        "challenge_b64url": challenge_b64,
        "chroma_sequence": chroma_seq,
        "gesture_prompt": GESTURE_CHALLENGES[nonce_bytes[0] % len(GESTURE_CHALLENGES)],
        "spoken_intent_phrase": spoken_phrase,
        "orb_trajectory": orb_trajectory,
        "min_dwell_ms": 1500.0,
        "challenge_digest_sha256": hashlib.sha256(
            f"{ticket_id}|{semantic_target}|{challenge_b64}|{'-'.join(chroma_seq)}".encode("utf-8")
        ).hexdigest(),
    }
    if enforce_gesture_prompt:
        out["enforce_gesture_prompt"] = True
    return out


def verify_multimodal_human_quorum_typed(
    submission: dict[str, Any],
    challenge: dict[str, Any],
    expected_rp_id: str,
    expected_origin: str,
    guardian_store: GuardianKeyStore,
    require_hardware_webauthn: bool = True,
) -> QuorumVerificationContract:
    """Enforce Combined Multi-Modal Human Verification Quorum and return QuorumVerificationContract."""
    if not isinstance(submission, dict) or not isinstance(challenge, dict):
        return QuorumVerificationContract(
            quorum_verified=False, failed_gate="SUBMISSION_FORMAT_GATE", reason="SUBMISSION_OBJECT_REQUIRED"
        )
    raw_dwell = submission.get("human_dwell_ms", 0.0)
    raw_min = challenge.get("min_dwell_ms", 1500.0)
    if isinstance(raw_dwell, bool) or isinstance(raw_min, bool):
        return QuorumVerificationContract(
            quorum_verified=False, failed_gate="COGNITIVE_DWELL_GATE", reason="NON_NUMERIC_DWELL_MS"
        )
    try:
        dwell_ms = float(raw_dwell)
        min_dwell = float(raw_min)
    except (TypeError, ValueError):
        return QuorumVerificationContract(
            quorum_verified=False, failed_gate="COGNITIVE_DWELL_GATE", reason="NON_NUMERIC_DWELL_MS"
        )
    if not (math.isfinite(dwell_ms) and math.isfinite(min_dwell)) or dwell_ms < min_dwell:
        return QuorumVerificationContract(
            quorum_verified=False,
            failed_gate="COGNITIVE_DWELL_GATE",
            reason=f"DWELL_BELOW_MINIMUM:{dwell_ms}<{min_dwell}ms",
        )

    raw_assertion = submission.get("webauthn_assertion")
    client_telem = submission.get("client_telemetry") if isinstance(submission.get("client_telemetry"), dict) else None
    if require_hardware_webauthn or (raw_assertion is not None and raw_assertion != {}):
        hardware_res = verify_webauthn_es256_assertion(
            assertion=raw_assertion if raw_assertion is not None else {},
            expected_challenge_b64url=str(challenge.get("challenge_b64url", "")),
            expected_rp_id=expected_rp_id,
            expected_origin=expected_origin,
            guardian_store=guardian_store,
            client_telemetry=client_telem,
        )
    else:
        hw_ok, hw_reason = reject_virtual_authenticator(client_telem)
        hardware_res = {"verified": False, "reason": hw_reason if not hw_ok else "HARDWARE_WEBAUTHN_OPTIONAL_OMITTED"}
        if not hw_ok:
            return QuorumVerificationContract(
                quorum_verified=False,
                failed_gate="HARDWARE_WEBAUTHN_REQUIRED",
                reason=hw_reason,
                webauthn=hardware_res,
            )

    if require_hardware_webauthn and hardware_res["verified"] is not True:
        return QuorumVerificationContract(
            quorum_verified=False,
            failed_gate="HARDWARE_WEBAUTHN_REQUIRED",
            reason=str(hardware_res.get("reason") or "HARDWARE_WEBAUTHN_REQUIRED"),
            webauthn=hardware_res,
        )
    if raw_assertion is not None and raw_assertion != {} and hardware_res["verified"] is not True:
        return QuorumVerificationContract(
            quorum_verified=False,
            failed_gate="HARDWARE_WEBAUTHN_REQUIRED",
            reason=str(hardware_res.get("reason") or "HARDWARE_WEBAUTHN_REQUIRED"),
            webauthn=hardware_res,
        )

    visual_res = verify_visual_screen_chroma_liveness(
        visual_evidence=submission.get("visual_evidence") or {},
        expected_chroma_sequence=challenge.get("chroma_sequence", CHROMA_PALETTE),
        expected_orb_trajectory=challenge.get("orb_trajectory"),
    )
    if not visual_res["verified"]:
        return QuorumVerificationContract(
            quorum_verified=False,
            failed_gate="VISUAL_SCREEN_CHROMA_LIVENESS_GATE",
            reason=visual_res["reason"],
            visual=visual_res,
        )

    gesture_ev = submission.get("gesture_evidence")
    audio_ev = submission.get("audio_evidence")
    if isinstance(gesture_ev, dict):
        expected_g = str(challenge.get("gesture_prompt", "")).strip().upper()
        submitted_g = str(gesture_ev.get("gesture_type", "")).strip().upper()
        if challenge.get("enforce_gesture_prompt") is True and expected_g and submitted_g != expected_g:
            gesture_res: dict[str, Any] = {
                "verified": False,
                "reason": f"GESTURE_PROMPT_MISMATCH:{submitted_g}!={expected_g}",
            }
        else:
            gesture_res = verify_physical_gesture_liveness(gesture_ev)
    else:
        gesture_res = {"verified": False, "reason": "NOT_PROVIDED"}

    audio_res = (
        verify_spoken_intent_lipsync(audio_ev, str(challenge.get("spoken_intent_phrase", "")))
        if isinstance(audio_ev, dict)
        else {"verified": False, "reason": "NOT_PROVIDED"}
    )

    if not (gesture_res["verified"] or audio_res["verified"]):
        return QuorumVerificationContract(
            quorum_verified=False,
            failed_gate="GESTURE_OR_AUDIO_LIPSYNC_GATE",
            reason=f"gesture={gesture_res['reason']};audio={audio_res['reason']}",
            gesture=gesture_res,
            audio=audio_res,
        )

    active_secondary = gesture_res["modality"] if gesture_res["verified"] else audio_res["modality"]
    cred_tag = hardware_res["credential_id"] if hardware_res.get("verified") is True else "OPTIONAL_UNBOUND"
    attestation_payload = (
        f"{challenge.get('challenge_digest_sha256')}|{cred_tag}|"
        f"{visual_res['camera_device_label']}|{active_secondary}|{dwell_ms:.1f}"
    )
    quorum_receipt_sha256 = hashlib.sha256(attestation_payload.encode("utf-8")).hexdigest()
    modalities: tuple[str, ...] = (
        (
            "HARDWARE_FINGERPRINT_WEBAUTHN_ES256_UV1",
            "VISUAL_SCREEN_CHROMA_3FRAME_LIVENESS",
            active_secondary,
        )
        if hardware_res.get("verified") is True
        else ("VISUAL_SCREEN_CHROMA_3FRAME_LIVENESS", active_secondary)
    )
    return QuorumVerificationContract(
        quorum_verified=True,
        modalities_verified=modalities,
        human_dwell_ms=round(dwell_ms, 1),
        quorum_receipt_sha256=quorum_receipt_sha256,
        webauthn=hardware_res,
        visual=visual_res,
        gesture=gesture_res,
        audio=audio_res,
    )


def verify_multimodal_human_quorum(
    submission: dict[str, Any],
    challenge: dict[str, Any],
    expected_rp_id: str,
    expected_origin: str,
    guardian_store: GuardianKeyStore,
    require_hardware_webauthn: bool = True,
) -> dict[str, Any]:
    """Enforce Combined Multi-Modal Human Verification Quorum returning dict."""
    return verify_multimodal_human_quorum_typed(
        submission=submission,
        challenge=challenge,
        expected_rp_id=expected_rp_id,
        expected_origin=expected_origin,
        guardian_store=guardian_store,
        require_hardware_webauthn=require_hardware_webauthn,
    ).to_dict()


__all__ = [
    "CHROMA_PALETTE",
    "GESTURE_CHALLENGES",
    "QuorumVerificationContract",
    "SPOKEN_WORDS_POOL",
    "VIRTUAL_CAMERA_BLOCKLIST",
    "VIRTUAL_CAMERA_KEYWORDS",
    "generate_multimodal_challenge",
    "pearson_correlation",
    "verify_multimodal_human_quorum",
    "verify_multimodal_human_quorum_typed",
    "verify_physical_gesture_liveness",
    "verify_spoken_intent_lipsync",
    "verify_visual_screen_chroma_liveness",
]
