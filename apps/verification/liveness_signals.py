"""
CompliAhead Multi-Modal Biometric Signal & Liveness Verifiers (`apps/verification/liveness_signals.py`).

Extracted from `apps/verification/biometric_quorum_engine.py` to enforce <= 380 LOC modularity,
blocking virtual/simulated/headless camera labels and fallback capture/audio modes,
dynamic chroma palette verification, AirPods 100Hz IMU nod liveness, and strict numeric type guards.
"""

from __future__ import annotations

import math
from typing import Any, Sequence

inferred_anger_or_yelling: bool = False

VIRTUAL_CAMERA_KEYWORDS: tuple[str, ...] = (
    "obs virtual camera",
    "obs-camera",
    "manycam",
    "snap camera",
    "camtwist",
    "loopback video",
    "v4l2loopback",
    "splitcam",
    "xsplit broadcaster",
    "ndi video",
    "droidcam virtual",
    "epoccam",
    "unavailable_camera",
    "simulated",
    "headless",
    "fallback",
)
VIRTUAL_CAMERA_BLOCKLIST: tuple[str, ...] = VIRTUAL_CAMERA_KEYWORDS

REJECTED_CAPTURE_MODES: frozenset[str] = frozenset(
    {
        "SIMULATED_DEMO_FALLBACK",
        "SIMULATED",
        "HEADLESS",
        "FALLBACK",
        "UNAVAILABLE_CAMERA",
    }
)

CHROMA_PALETTE: tuple[str, ...] = ("CYAN", "MAGENTA", "YELLOW")
GESTURE_CHALLENGES: tuple[str, ...] = (
    "WINK_LEFT_EYE",
    "THUMBS_UP",
    "NOD_HEAD_TWICE",
    "AIRPODS_IMU_NOD_TWICE",
)
SPOKEN_WORDS_POOL: tuple[str, ...] = (
    "anchor",
    "beacon",
    "cipher",
    "delta",
    "ember",
    "falcon",
    "granite",
    "harbor",
    "ivory",
    "jade",
    "kestrel",
    "lantern",
    "marble",
    "nimbus",
    "onyx",
    "prism",
)


def _safe_float(val: Any) -> float | None:
    if isinstance(val, bool):
        return None
    try:
        out = float(val)
    except (TypeError, ValueError):
        return None
    return out if math.isfinite(out) else None


def _detect_rejected_mode(evidence: dict[str, Any]) -> str:
    for key in ("capture_mode", "audio_mode", "mode"):
        raw = evidence.get(key)
        if raw is None:
            continue
        norm = str(raw).strip().upper()
        if not norm:
            continue
        if norm in REJECTED_CAPTURE_MODES or any(
            tok in norm for tok in ("SIMULATED", "HEADLESS", "FALLBACK", "UNAVAILABLE_CAMERA")
        ):
            return norm
    return ""


def pearson_correlation(xs: Sequence[float], ys: Sequence[float]) -> float:
    """Compute exact sample Pearson correlation coefficient r in [-1.0, 1.0]."""
    if not isinstance(xs, (list, tuple)) or not isinstance(ys, (list, tuple)):
        return 0.0
    n = min(len(xs), len(ys))
    if n < 4:
        return 0.0
    fx: list[float] = []
    fy: list[float] = []
    for i in range(n):
        vx, vy = _safe_float(xs[i]), _safe_float(ys[i])
        if vx is None or vy is None:
            return 0.0
        fx.append(vx)
        fy.append(vy)
    mx = sum(fx) / n
    my = sum(fy) / n
    num = sum((fx[i] - mx) * (fy[i] - my) for i in range(n))
    den_x = sum((fx[i] - mx) ** 2 for i in range(n))
    den_y = sum((fy[i] - my) ** 2 for i in range(n))
    denom = math.sqrt(den_x * den_y)
    if not math.isfinite(denom) or denom <= 1e-12:
        return 0.0
    return max(-1.0, min(1.0, num / denom))


def verify_visual_screen_chroma_liveness(
    visual_evidence: dict[str, Any],
    expected_chroma_sequence: Sequence[str] = CHROMA_PALETTE,
    expected_orb_trajectory: Sequence[dict[str, float]] | None = None,
) -> dict[str, Any]:
    """Verify live human face presence via physical camera label, dynamic chroma shifts, and orb tracking."""
    if not isinstance(visual_evidence, dict):
        return {"verified": False, "reason": "INVALID_VISUAL_EVIDENCE"}
    bad_mode = _detect_rejected_mode(visual_evidence)
    if bad_mode:
        return {"verified": False, "reason": f"SIMULATED_OR_HEADLESS_CAPTURE_MODE_REJECTED:{bad_mode}"}
    cam_label = str(visual_evidence.get("camera_device_label", "")).strip()
    cam_low = cam_label.casefold()
    if not cam_low:
        return {"verified": False, "reason": "MISSING_CAMERA_DEVICE_LABEL"}
    for blocked in VIRTUAL_CAMERA_KEYWORDS:
        if blocked in cam_low:
            return {"verified": False, "reason": f"VIRTUAL_CAMERA_BLOCKED:{cam_label}"}

    seq = list(expected_chroma_sequence) if expected_chroma_sequence else list(CHROMA_PALETTE)
    raw_frames = visual_evidence.get("chroma_frames_rgb")
    if not isinstance(raw_frames, (list, tuple)) or len(raw_frames) < len(seq) or len(seq) < 3:
        return {"verified": False, "reason": "INSUFFICIENT_CHROMA_FRAMES"}
    frames = list(raw_frames)

    deltas: list[float] = []
    parsed_rgbs: list[tuple[float, float, float]] = []
    for idx, color in enumerate(seq):
        rgb = frames[idx]
        if not isinstance(rgb, dict):
            return {"verified": False, "reason": f"INVALID_CHROMA_FRAME:{color}"}
        r = _safe_float(rgb.get("r"))
        g = _safe_float(rgb.get("g"))
        b = _safe_float(rgb.get("b"))
        if r is None or g is None or b is None:
            return {"verified": False, "reason": f"NON_NUMERIC_OR_NON_FINITE_CHROMA_RGB:{color}"}
        c_up = str(color).upper()
        if c_up == "CYAN":
            dom = ((g + b) / 2.0) - r
        elif c_up == "MAGENTA":
            dom = ((r + b) / 2.0) - g
        elif c_up == "YELLOW":
            dom = ((r + g) / 2.0) - b
        else:
            return {"verified": False, "reason": f"UNSUPPORTED_CHROMA_COLOR:{c_up}"}
        if dom < 6.0:
            return {"verified": False, "reason": f"SCREEN_CHROMA_REFLECTION_FAILED:{c_up}:delta={dom:.2f}<6.0"}
        deltas.append(round(dom, 3))
        parsed_rgbs.append((r, g, b))

    inter_frame_shift = 0.0
    for i in range(len(parsed_rgbs) - 1):
        a_r, a_g, a_b = parsed_rgbs[i]
        b_r, b_g, b_b = parsed_rgbs[i + 1]
        inter_frame_shift += max(abs(a_r - b_r), abs(a_g - b_g), abs(a_b - b_b))
    if inter_frame_shift < 12.0:
        return {"verified": False, "reason": f"STATIC_DEEPFAKE_REPLAY_DETECTED:shift={inter_frame_shift:.2f}"}

    orb_rx, orb_ry = 1.0, 1.0
    observed_orb = visual_evidence.get("observed_orb_track")
    if expected_orb_trajectory and isinstance(observed_orb, list):
        exp_x: list[float] = []
        exp_y: list[float] = []
        obs_x: list[float] = []
        obs_y: list[float] = []
        for p in expected_orb_trajectory:
            if not isinstance(p, dict):
                return {"verified": False, "reason": "INVALID_EXPECTED_ORB_TRAJECTORY"}
            px, py = _safe_float(p.get("x")), _safe_float(p.get("y"))
            if px is None or py is None:
                return {"verified": False, "reason": "NON_FINITE_EXPECTED_ORB_POINT"}
            exp_x.append(px)
            exp_y.append(py)
        for p in observed_orb:
            if not isinstance(p, dict):
                return {"verified": False, "reason": "INVALID_OBSERVED_ORB_POINT"}
            ox, oy = _safe_float(p.get("x")), _safe_float(p.get("y"))
            if ox is None or oy is None:
                return {"verified": False, "reason": "NON_FINITE_OBSERVED_ORB_POINT"}
            obs_x.append(ox)
            obs_y.append(oy)
        orb_rx, orb_ry = pearson_correlation(exp_x, obs_x), pearson_correlation(exp_y, obs_y)
        if orb_rx < 0.80 or orb_ry < 0.80:
            return {"verified": False, "reason": f"SECURITY_ORB_TRAJECTORY_MISMATCH:rx={orb_rx:.3f},ry={orb_ry:.3f}"}

    return {
        "verified": True,
        "reason": "VISUAL_CHROMA_AND_ORB_LIVENESS_VERIFIED",
        "camera_device_label": cam_label,
        "chroma_dominance_deltas": deltas,
        "orb_correlation": {"rx": round(orb_rx, 4), "ry": round(orb_ry, 4)},
    }


def verify_physical_gesture_liveness(gesture_evidence: dict[str, Any]) -> dict[str, Any]:
    """Verify physical human gesture kinematics supporting wink, thumbs-up, and head/AirPods nod."""
    if not isinstance(gesture_evidence, dict):
        return {"verified": False, "reason": "INVALID_GESTURE_EVIDENCE"}
    bad_mode = _detect_rejected_mode(gesture_evidence)
    if bad_mode:
        return {"verified": False, "reason": f"SIMULATED_OR_HEADLESS_GESTURE_MODE_REJECTED:{bad_mode}"}
    gtype = str(gesture_evidence.get("gesture_type", "")).strip().upper()
    if gtype in ("WINK_LEFT_EYE", "WINK_RIGHT_EYE"):
        ear_a = _safe_float(gesture_evidence.get("left_ear", 0.30))
        ear_b = _safe_float(gesture_evidence.get("right_ear", 0.30))
        if ear_a is None or ear_b is None:
            return {"verified": False, "reason": "NON_FINITE_EAR_VALUES"}
        closed_eye, open_eye = min(ear_a, ear_b), max(ear_a, ear_b)
        if closed_eye <= 0.16 and open_eye >= 0.24 and (open_eye - closed_eye) >= 0.10:
            return {"verified": True, "modality": "GESTURE_EYE_WINK", "asymmetry": round(open_eye - closed_eye, 3)}
        return {"verified": False, "reason": "WINK_KINEMATICS_INVALID"}

    if gtype == "THUMBS_UP":
        thumb_ext = _safe_float(gesture_evidence.get("thumb_extension_ratio", 0.0))
        hold_ms = _safe_float(gesture_evidence.get("hold_duration_ms", 0.0))
        raw_curled = gesture_evidence.get("curled_fingers_count", 0)
        if thumb_ext is None or hold_ms is None or isinstance(raw_curled, bool):
            return {"verified": False, "reason": "NON_FINITE_THUMBS_UP_VALUES"}
        try:
            curled_fingers = int(raw_curled)
        except (TypeError, ValueError):
            return {"verified": False, "reason": "NON_NUMERIC_CURLED_FINGERS"}
        if thumb_ext >= 0.70 and curled_fingers >= 3 and hold_ms >= 350.0:
            return {"verified": True, "modality": "GESTURE_THUMBS_UP", "hold_duration_ms": hold_ms}
        return {"verified": False, "reason": "THUMBS_UP_LANDMARKS_INVALID"}

    if gtype in ("NOD_HEAD_TWICE", "AIRPODS_IMU_NOD_TWICE"):
        raw_series = gesture_evidence.get("pitch_degrees_series")
        if raw_series is None:
            raw_series = gesture_evidence.get("imu_pitch_series")
        if not isinstance(raw_series, (list, tuple)):
            return {"verified": False, "reason": "INVALID_PITCH_SERIES"}
        pitch_series: list[float] = []
        for item in raw_series:
            fv = _safe_float(item)
            if fv is None:
                return {"verified": False, "reason": "NON_FINITE_PITCH_SERIES"}
            pitch_series.append(fv)
        peaks = sum(
            1
            for i in range(1, len(pitch_series) - 1)
            if pitch_series[i] <= -10.0
            and pitch_series[i] <= pitch_series[i - 1]
            and pitch_series[i] <= pitch_series[i + 1]
        )
        if peaks >= 2:
            mod = "GESTURE_AIRPODS_100HZ_IMU" if gtype == "AIRPODS_IMU_NOD_TWICE" else "GESTURE_HEAD_NOD"
            return {"verified": True, "modality": mod, "nod_peaks": peaks}
        return {"verified": False, "reason": f"NOD_PEAKS_INSUFFICIENT:{peaks}<2"}

    return {"verified": False, "reason": f"UNSUPPORTED_OR_MISSING_GESTURE:{gtype}"}


def verify_spoken_intent_lipsync(audio_evidence: dict[str, Any], expected_phrase: str) -> dict[str, Any]:
    """Verify Spoken Intent Phrase + Lip-Sync Acoustic-Visual Correlation."""
    if not isinstance(audio_evidence, dict):
        return {"verified": False, "reason": "INVALID_AUDIO_EVIDENCE"}
    bad_mode = _detect_rejected_mode(audio_evidence)
    if bad_mode:
        return {"verified": False, "reason": f"SIMULATED_OR_HEADLESS_AUDIO_MODE_REJECTED:{bad_mode}"}
    transcript = " ".join(str(audio_evidence.get("recognized_transcript", "")).casefold().split())
    target = " ".join(str(expected_phrase or "").casefold().split())
    if not target or transcript != target:
        return {"verified": False, "reason": "SPOKEN_INTENT_PHRASE_MISMATCH"}

    raw_mar = audio_evidence.get("mouth_aperture_series")
    raw_rms = audio_evidence.get("audio_rms_series")
    if not isinstance(raw_mar, (list, tuple)) or not isinstance(raw_rms, (list, tuple)):
        return {"verified": False, "reason": "INVALID_LIPSYNC_SERIES"}
    mouth_mar: list[float] = []
    audio_rms: list[float] = []
    for item in raw_mar:
        fv = _safe_float(item)
        if fv is None:
            return {"verified": False, "reason": "NON_FINITE_MOUTH_SERIES"}
        mouth_mar.append(fv)
    for item in raw_rms:
        fv = _safe_float(item)
        if fv is None:
            return {"verified": False, "reason": "NON_FINITE_AUDIO_RMS_SERIES"}
        audio_rms.append(fv)
    if len(mouth_mar) < 6 or len(audio_rms) < 6:
        return {"verified": False, "reason": "INSUFFICIENT_LIPSYNC_SERIES_SAMPLES"}

    r_sync = pearson_correlation(mouth_mar, audio_rms)
    if r_sync < 0.75:
        return {"verified": False, "reason": f"VOICE_CLONE_OR_DESYNC_REJECTED:lipsync_r={r_sync:.3f}<0.75"}

    return {
        "verified": True,
        "modality": "AUDIO_SPOKEN_LIPSYNC",
        "lipsync_pearson_r": round(r_sync, 4),
    }


__all__ = [
    "CHROMA_PALETTE",
    "GESTURE_CHALLENGES",
    "REJECTED_CAPTURE_MODES",
    "SPOKEN_WORDS_POOL",
    "VIRTUAL_CAMERA_BLOCKLIST",
    "VIRTUAL_CAMERA_KEYWORDS",
    "pearson_correlation",
    "verify_physical_gesture_liveness",
    "verify_spoken_intent_lipsync",
    "verify_visual_screen_chroma_liveness",
]
