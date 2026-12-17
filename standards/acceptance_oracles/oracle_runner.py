#!/usr/bin/env python3
"""
CompliAhead Dual Positive + Negative Behavioral Acceptance Oracles (`standards/acceptance_oracles/oracle_runner.py`).

Enforces `SYN-F74-07`: every locked capability pillar must pass BOTH a positive functional
execution assertion AND a negative adversarial/tampered falsification assertion.
`ORACLE_01`..`ORACLE_07` live here; the v1 Wave-2 pairs `ORACLE_08`..`ORACLE_12` live in `v1_oracles.py`.
"""

from __future__ import annotations

import json, os, secrets, shutil, sys, tempfile
from pathlib import Path
from typing import Any

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.desktop_shell.deep_link_router import parse_and_validate_deep_link  # noqa: E402
from apps.verification.biometric_quorum_engine import (  # noqa: E402
    generate_multimodal_challenge,
    verify_multimodal_human_quorum,
    verify_physical_gesture_liveness,
    verify_visual_screen_chroma_liveness,
)
from apps.verification.webauthn_crypto import GuardianKeyStore  # noqa: E402
from bootstrap.questionnaire_wizard import render_project_core_values  # noqa: E402
from cloud.zk_local_bridge import (  # noqa: E402
    open_zk_attestation_envelope,
    seal_zk_attestation_envelope,
    verify_zero_source_code_leakage,
)
from engine.integrity_ledger import PersistentWormLedgerFIM  # noqa: E402
from engine.policy_gate import PolicyGate, ScanContext  # noqa: E402
from shields.brand_clearance import evaluate_brand_trademark_clearance  # noqa: E402
from standards.acceptance_oracles.v1_oracles import V1_ORACLE_RUNNERS  # noqa: E402

inferred_anger_or_yelling: bool = False
_CHROMA_SEQ: list[dict[str, int]] = [
    {"r": 80, "g": 170, "b": 172},
    {"r": 172, "g": 80, "b": 168},
    {"r": 175, "g": 170, "b": 80},
]


def _make_isolated_gate(source_ws: Path, tmp_dir: Path) -> PolicyGate:
    for rel in ("governance/CORE-VALUES-MASTER.md", "governance/AIMS_AND_GDPR_CHARTER.json", "standards/domain_rules.json"):
        src = source_ws / rel
        if src.is_file():
            dst = tmp_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
    return PolicyGate(tmp_dir, PersistentWormLedgerFIM(tmp_dir))


def _oracle_01_f57_epistemic(ws: Path) -> tuple[bool, bool, str]:
    with tempfile.TemporaryDirectory(prefix="ora01_") as tmp:
        gate = _make_isolated_gate(ws, Path(tmp))
        pos = gate.evaluate_context(
            ScanContext(action_type="content_scan", tool_name="oracle", content_text="Classified as SUSPECTED_SECURITY_EXPOSURE pending forensic review.")
        )
        unverified_claim = "CONFIRMED_DATA_" + "BREACH"
        neg = gate.evaluate_context(
            ScanContext(action_type="content_scan", tool_name="oracle", content_text=f"Public notice: {unverified_claim} occurred today.")
        )
        neg_codes = {f.code for f in neg.findings}
    return bool(pos.allowed), ((not bool(neg.allowed)) and "F57_UNVERIFIED_BREACH_CONFESSION" in neg_codes), "F57 epistemic anti-false-confession gate"


def _oracle_02_all_caps_neutrality(ws: Path) -> tuple[bool, bool, str]:
    with tempfile.TemporaryDirectory(prefix="ora02_") as tmp:
        gate = _make_isolated_gate(ws, Path(tmp))
        lower_res = gate.evaluate_context(
            ScanContext(action_type="content_scan", tool_name="oracle", content_text="please verify compliance status for release")
        )
        upper_res = gate.evaluate_context(
            ScanContext(action_type="content_scan", tool_name="oracle", content_text="PLEASE VERIFY COMPLIANCE STATUS FOR RELEASE")
        )
        pos_ok = bool(lower_res.allowed) and bool(upper_res.allowed) and (lower_res.findings == upper_res.findings == ())
        synthetic_tok = "sk-" + ("a1b2" * 7)
        bad_res = gate.evaluate_context(
            ScanContext(action_type="content_scan", tool_name="oracle", content_text=f"CONFIRM PRODUCTION CREDENTIAL {synthetic_tok}")
        )
    return pos_ok, (not bool(bad_res.allowed)), "ALL CAPS visual clarity parity + secret block"


def _oracle_03_trademark_ipa() -> tuple[bool, bool, str]:
    pos = evaluate_brand_trademark_clearance({"package.json": json.dumps({"name": "ZephyrQuill"})})
    neg_nomos = evaluate_brand_trademark_clearance({"package.json": json.dumps({"name": "Nomos"})})
    neg_norm = evaluate_brand_trademark_clearance({"package.json": json.dumps({"name": "NormAi"})})
    return bool(pos.get("cleared")), (not bool(neg_nomos.get("cleared")) and not bool(neg_norm.get("cleared"))), "Class 9/42 IPA brand clearance"


def _oracle_04_biometric_quorum() -> tuple[bool, bool, str]:
    vis_ok = verify_visual_screen_chroma_liveness({"camera_device_label": "Built-in FaceTime Camera", "chroma_frames_rgb": _CHROMA_SEQ})
    gest_ok = verify_physical_gesture_liveness({"gesture_type": "WINK_LEFT_EYE", "left_ear": 0.11, "right_ear": 0.30})
    pos_ok = bool(vis_ok.get("verified")) and bool(gest_ok.get("verified"))

    obs_res = verify_visual_screen_chroma_liveness({"camera_device_label": "OBS Virtual Camera", "chroma_frames_rgb": _CHROMA_SEQ})
    obs_blocked = (not bool(obs_res.get("verified"))) and "VIRTUAL_CAMERA" in str(obs_res.get("reason", ""))
    ch = generate_multimodal_challenge("DEPLOY")
    nan_res = verify_multimodal_human_quorum({"human_dwell_ms": float("nan")}, ch, "localhost", "http://localhost:8430", GuardianKeyStore())
    nan_blocked = (not bool(nan_res.get("quorum_verified"))) and nan_res.get("failed_gate") == "COGNITIVE_DWELL_GATE"
    return pos_ok, (obs_blocked and nan_blocked), "Multi-modal chroma + OBS block + NaN dwell rejection"


def _oracle_05_zk_e2ee_bridge() -> tuple[bool, bool, str]:
    key = secrets.token_bytes(32)
    att = {
        "session_id": "ora_sess_1",
        "seq_no": 1,
        "workspace_tree_sha256": "a" * 64,
        "readiness_score_pct": 100.0,
        "allowed": True,
    }
    env = seal_zk_attestation_envelope(att, key, "ora_sess_1", seq_no=1)
    opened = open_zk_attestation_envelope(env, key, expected_session_id="ora_sess_1", min_seq_no=1)
    pos_ok = opened["readiness_score_pct"] == 100.0 and opened["allowed"] is True

    leaked_blocked = False
    try:
        verify_zero_source_code_leakage({**att, "profile": "../etc/passwd"})
    except ValueError as exc:
        leaked_blocked = "LEAKAGE" in str(exc) or "FORBIDDEN" in str(exc) or "TRAVERSAL" in str(exc) or "PATH" in str(exc)

    tampered_blocked = False
    bad_env = dict(env)
    bad_env["seq_no"] = 99
    try:
        open_zk_attestation_envelope(bad_env, key, expected_session_id="ora_sess_1", min_seq_no=1)
    except ValueError as exc:
        tampered_blocked = "TAG" in str(exc) or "HMAC" in str(exc) or "SEQ" in str(exc) or "MISMATCH" in str(exc)

    return pos_ok, (leaked_blocked and tampered_blocked), "Zero-knowledge E2EE AEAD + path-leakage block"


def _oracle_06_deep_link_router() -> tuple[bool, bool, str]:
    parsed = parse_and_validate_deep_link("compliahead://studio?tab=quorum")
    pos_ok = parsed.action == "studio" and parsed.params.get("tab") == "quorum"

    bad_host_blocked = False
    try:
        parse_and_validate_deep_link("compliahead://evil_exec?cmd=sh")
    except ValueError as exc:
        bad_host_blocked = "UNKNOWN_DEEP_LINK_ACTION" in str(exc)

    trav_blocked = False
    try:
        parse_and_validate_deep_link("compliahead://bootstrap?workspace=%2e%2e/secret")
    except ValueError as exc:
        trav_blocked = "PATH_TRAVERSAL_IN_WORKSPACE_REJECTED" in str(exc)

    return pos_ok, (bad_host_blocked and trav_blocked), "Deep-link host allowlist + percent-encoded traversal block"


def _oracle_07_covenant_statutory_floor(ws: Path) -> tuple[bool, bool, str]:
    rendered_md = render_project_core_values("customize_sections", disabled_sections=["zero_remarks"], workspace_root=ws)
    pos_ok = "ALL CAPS" in rendered_md and "### 2.5" not in rendered_md

    floor_blocked = False
    try:
        render_project_core_values("customize_sections", disabled_sections=["all_caps_neutrality"], workspace_root=ws)
    except ValueError as exc:
        floor_blocked = "STATUTORY" in str(exc) or "MANDATORY" in str(exc) or "CANNOT_DISABLE" in str(exc) or "FLOOR" in str(exc)

    return pos_ok, floor_blocked, "Customize-sections optional toggle + mandatory floor immutability"


def run_all_acceptance_oracles(workspace_root: Path | None = None) -> dict[str, Any]:
    """Execute all 12 positive + negative acceptance oracle pairs (`ORACLE_01`..`ORACLE_12`)."""
    ws = Path(workspace_root or ROOT).resolve()
    runners = [
        ("ORACLE_01_F57_EPISTEMIC", lambda: _oracle_01_f57_epistemic(ws)),
        ("ORACLE_02_ALL_CAPS_NEUTRALITY", lambda: _oracle_02_all_caps_neutrality(ws)),
        ("ORACLE_03_TRADEMARK_IPA", _oracle_03_trademark_ipa),
        ("ORACLE_04_BIOMETRIC_QUORUM", _oracle_04_biometric_quorum),
        ("ORACLE_05_ZK_E2EE_BRIDGE", _oracle_05_zk_e2ee_bridge),
        ("ORACLE_06_DEEP_LINK_ROUTER", _oracle_06_deep_link_router),
        ("ORACLE_07_COVENANT_STATUTORY_FLOOR", lambda: _oracle_07_covenant_statutory_floor(ws)),
        *V1_ORACLE_RUNNERS,
    ]
    results: list[dict[str, Any]] = []
    pos_count = 0
    neg_count = 0
    for oid, fn in runners:
        try:
            p_ok, n_ok, label = fn()
        except Exception as exc:  # noqa: BLE001
            p_ok, n_ok, label = False, False, f"ORACLE_EXCEPTION:{type(exc).__name__}:{exc}"
        if p_ok:
            pos_count += 1
        if n_ok:
            neg_count += 1
        results.append(
            {
                "oracle_id": oid,
                "description": label,
                "positive_passed": p_ok,
                "negative_falsification_passed": n_ok,
                "passed": bool(p_ok and n_ok),
            }
        )
    all_ok = all(r["passed"] for r in results)
    return {
        "all_passed": all_ok,
        "oracles_executed": len(results),
        "positive_assertions": pos_count,
        "negative_falsifications": neg_count,
        "results": results,
    }


if __name__ == "__main__":
    os.umask(0o077)
    summary = run_all_acceptance_oracles()
    sys.stdout.write(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    raise SystemExit(0 if summary["all_passed"] else 1)
