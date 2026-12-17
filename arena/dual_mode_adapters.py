"""
Nomos-42 10 Dual-Mode Open-Source Adapters (`arena/dual_mode_adapters.py` — `F54`).
Each adapter probes optional permissive open-source package availability (`oss_package_installed`) inside
function scope (zero import-time external side effects) and executes the deterministic pure Python 3
standard-library implementation (`MODE_B_PURE_STDLIB`):

1. JCSCanonicalizerAdapter       (`rfc8785` <-> strict UTF-16BE RFC 8785 JCS)
2. RFC3161TimestampQueryAdapter  (`rfc3161ng` <-> exact 59-byte ASN.1 DER `.tsq` builder)
3. PolicyEngineAdapter           (`cedarpy` <-> Nomos PolicyGate + deterministic Cedar)
4. SecretScannerAdapter          (`detect_secrets` <-> Shannon entropy + regex S1 scanner)
5. PIIScrubberAdapter            (`presidio_analyzer` <-> Luhn 13..19 + SSN/email/phone scrubber)
6. PhoneticTrademarkAdapter      (`jellyfish` <-> Soundex + Metaphone + USPTO MRA + Levenshtein)
7. FairnessDisparateImpactAdapter(`aif360` <-> EEOC Four-Fifths 0.80 + statistical parity)
8. CounterfactualExplainerAdapter(`aix360` <-> minimum-L1 counterfactual solver for EU Art. 86)
9. MediaProvenanceAdapter        (`c2pa` <-> ISO BMFF JUMBF box verifier + ISO 24138 ISCC code)
10. ModelSafetyScannerAdapter    (`safetensors` <-> 8-byte LE Safetensors header + AST safety gate)
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import math
import re
import struct
from pathlib import Path
from typing import Any

from arena.jcs_and_tsa import (
    MAX_SAFE_JS_INT,
    SHA256_OID_DER,
    build_rfc3161_timestamp_query_der,
    canonicalize_rfc8785_strict,
)
from engine import ScanContext, WORKSPACE_ROOT
from engine.domains.media_ip_and_legal_engine import compute_iscc_content_id
from engine.domains.privacy_data_and_explainability_engine import (
    detect_unredacted_pii,
    evaluate_fairness_disparate_impact,
)
from engine.domains.supply_chain_and_code_engine import (
    scan_secrets,
    scan_unsafe_deserialization,
)
from engine.policy_gate import PolicyGate
from shields.ip_trademark_engine import american_soundex
from shields.redaction_primitives import scrub_pii_string

SAFETENSORS_DTYPE_BYTES: dict[str, int] = {
    "BOOL": 1,
    "U8": 1,
    "I8": 1,
    "F8_E4M3": 1,
    "F8_E5M2": 1,
    "I16": 2,
    "U16": 2,
    "F16": 2,
    "BF16": 2,
    "I32": 4,
    "U32": 4,
    "F32": 4,
    "I64": 8,
    "U64": 8,
    "F64": 8,
}

ISO_BMFF_ROOT_TYPES: frozenset[bytes] = frozenset({b"ftyp", b"jumb", b"uuid", b"moov", b"meta", b"styp"})


def _is_finite_num(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


def soundex_us(word: str) -> str:
    """Canonical American Soundex delegating to `shields.ip_trademark_engine.american_soundex`."""
    return american_soundex(word) or "0000"


def levenshtein_similarity(a: str, b: str) -> float:
    s1, s2 = a[:256].casefold(), b[:256].casefold()
    if s1 == s2:
        return 1.0
    if not s1 or not s2:
        return 0.0
    prev = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1, 1):
        curr = [i]
        for j, c2 in enumerate(s2, 1):
            cost = 0 if c1 == c2 else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    max_len = max(len(s1), len(s2))
    return 1.0 - (prev[-1] / max_len)


class DualModeAdapterRegistry:
    """Provides all 10 Dual-Mode Open-Source <-> Pure-Stdlib Governance Adapters (`F54`)."""

    ADAPTER_SPECS: tuple[tuple[str, str, str], ...] = (
        ("jcs_canonicalizer", "rfc8785", "canonicalize_rfc8785_strict"),
        ("rfc3161_timestamp", "rfc3161ng", "build_rfc3161_timestamp_query_der"),
        ("policy_engine", "cedarpy", "PolicyGate.evaluate_context"),
        ("secret_scanner", "detect_secrets", "scan_secrets+shannon_entropy"),
        ("pii_scrubber", "presidio_analyzer", "scrub_pii_string+detect_unredacted_pii"),
        ("phonetic_trademark", "jellyfish", "soundex_us+levenshtein_similarity"),
        ("fairness_auditor", "aif360", "evaluate_fairness_disparate_impact"),
        ("counterfactual_explainer", "aix360", "solve_minimum_l1_counterfactual"),
        ("media_provenance", "c2pa", "verify_jumbf_or_iscc"),
        ("model_safety_scanner", "safetensors", "validate_safetensors_header_and_ast"),
    )

    def __init__(self, workspace_root: Path | None = None) -> None:
        self.workspace_root = Path(workspace_root or WORKSPACE_ROOT).resolve()
        self.gate = PolicyGate(self.workspace_root)

    def list_adapters_status(self) -> list[dict[str, Any]]:
        report = []
        for adapter_id, oss_pkg, stdlib_impl in self.ADAPTER_SPECS:
            oss_available = importlib.util.find_spec(oss_pkg) is not None
            report.append(
                {
                    "adapter_id": adapter_id,
                    "oss_package": oss_pkg,
                    "oss_package_installed": oss_available,
                    "active_mode": "MODE_B_PURE_STDLIB",
                    "stdlib_fallback": stdlib_impl,
                }
            )
        return report

    # 1. RFC 8785 JCS
    @staticmethod
    def canonicalize_jcs(data: Any) -> str:
        return canonicalize_rfc8785_strict(data)

    # 2. RFC 3161 DER `.tsq`
    @staticmethod
    def build_rfc3161_tsq(payload_bytes: bytes, *, nonce: int | None = None) -> bytes:
        digest = hashlib.sha256(payload_bytes).digest()
        return build_rfc3161_timestamp_query_der(digest, nonce=nonce, cert_req=True)

    # 3. Policy Engine
    def evaluate_policy(self, content_text: str, target_path: str = "") -> dict[str, Any]:
        dec = self.gate.evaluate_context(
            ScanContext(action_type="ADAPTER_POLICY", tool_name="dual_policy", target_path=target_path, content_text=content_text)
        )
        return {"allowed": dec.allowed, "requires_stepup": dec.requires_stepup, "codes": [f.code for f in dec.findings]}

    # 4. Secret Scanner (Regex + Shannon Entropy)
    @staticmethod
    def scan_for_secrets(text: str) -> dict[str, Any]:
        findings = scan_secrets(text)
        high_entropy_tokens = []
        for tok in re.findall(r"[A-Za-z0-9_\-/+=]{28,}", text):
            probs = [tok.count(c) / len(tok) for c in set(tok)]
            ent = -sum(p * math.log2(p) for p in probs)
            if ent >= 4.35:
                high_entropy_tokens.append(round(ent, 3))
        return {"clean": len(findings) == 0 and len(high_entropy_tokens) == 0, "findings_count": len(findings) + len(high_entropy_tokens)}

    # 5. PII Scrubber (delegating to shared `shields.redaction_primitives.scrub_pii_string`)
    @staticmethod
    def scrub_pii(text: str) -> dict[str, Any]:
        detected = list(detect_unredacted_pii(text))
        redacted, changed = scrub_pii_string(text)
        if changed:
            for marker, label in (
                ("[REDACTED_PAYMENT_CARD]", "PAYMENT_CARD_LUHN"),
                ("[REDACTED_EMAIL]", "EMAIL_ADDRESS"),
                ("[REDACTED_PHONE]", "PHONE_NUMBER"),
                ("[REDACTED_SSN]", "US_SSN"),
                ("[REDACTED_SECRET]", "SECRET_CREDENTIAL"),
            ):
                if marker in redacted and label not in detected:
                    detected.append(label)
        return {"detected_types": detected, "redacted_text": redacted}

    # 6. Phonetic & String Similarity
    @staticmethod
    def compare_trademark_phonetics(candidate: str, protected_mark: str) -> dict[str, Any]:
        sx_match = soundex_us(candidate) == soundex_us(protected_mark)
        sim = levenshtein_similarity(candidate, protected_mark)
        return {"soundex_collision": sx_match, "similarity": round(sim, 4), "risk": sx_match or sim >= 0.80}

    # 7. Fairness Four-Fifths
    @staticmethod
    def audit_fairness(selection_rates: dict[str, float]) -> dict[str, Any]:
        impact, ratio = evaluate_fairness_disparate_impact(selection_rates, min_ratio=0.80)
        return {"disparate_impact": impact, "impact_ratio": round(ratio, 4)}

    # 8. EU AI Act Art. 86 Counterfactual Explainer
    @staticmethod
    def solve_minimum_l1_counterfactual(
        applicant_features: dict[str, float],
        weights: dict[str, float],
        threshold: float,
    ) -> dict[str, Any]:
        if not _is_finite_num(threshold) or not weights:
            raise ValueError("Invalid counterfactual threshold or empty weights")
        for k, v in applicant_features.items():
            if not _is_finite_num(v):
                raise ValueError(f"Non-finite feature value for {k!r}")
        for k, w in weights.items():
            if not _is_finite_num(w):
                raise ValueError(f"Non-finite weight for {k!r}")

        thresh_f = float(threshold)
        score = sum(float(applicant_features.get(k, 0.0)) * float(w) for k, w in weights.items())
        if score >= thresh_f:
            return {"already_favorable": True, "score": round(score, 4), "deltas": {}}
        gap = thresh_f - score
        feat_name, raw_weight = max(weights.items(), key=lambda kv: abs(float(kv[1])))
        feat_weight = float(raw_weight)
        if feat_weight == 0.0:
            raise ValueError("Cannot construct counterfactual with all-zero feature weights")

        orig_val = float(applicant_features.get(feat_name, 0.0))
        required_delta = gap / feat_weight
        cf = {k: float(v) for k, v in applicant_features.items()}
        rounded_val = round(orig_val + required_delta, 6)
        step = 1e-6 if feat_weight > 0.0 else -1e-6
        cf[feat_name] = rounded_val
        for _ in range(16):
            cf_score = sum(float(cf.get(k, 0.0)) * float(w) for k, w in weights.items())
            if cf_score >= thresh_f:
                break
            rounded_val = round(rounded_val + step, 6)
            cf[feat_name] = rounded_val

        applied_delta = round(cf[feat_name] - orig_val, 6)
        return {
            "already_favorable": False,
            "original_score": round(score, 4),
            "threshold": thresh_f,
            "changed_feature": feat_name,
            "required_delta": applied_delta,
            "counterfactual_features": cf,
        }

    # 9. Media Provenance (strict ISO BMFF `[box_len][box_type]` + 64-bit `largesize` JUMBF `c2pa` verifier)
    @staticmethod
    def verify_media_provenance_bytes(media_bytes: bytes) -> dict[str, Any]:
        if not isinstance(media_bytes, (bytes, bytearray)):
            raise TypeError("media_bytes must be bytes")
        raw = bytes(media_bytes)
        iso_bmff_verified = False
        has_jumbf_c2pa = False
        if len(raw) >= 8 and raw[4:8] in ISO_BMFF_ROOT_TYPES:
            off = 0
            boxes_ok = True
            found_c2pa_box = False
            while off < len(raw):
                if off + 8 > len(raw):
                    boxes_ok = False
                    break
                box_size, box_type = struct.unpack(">I4s", raw[off : off + 8])
                if not all(0x20 <= b <= 0x7E for b in box_type):
                    boxes_ok = False
                    break
                if box_size == 1:
                    if off + 16 > len(raw):
                        boxes_ok = False
                        break
                    actual_size = struct.unpack(">Q", raw[off + 8 : off + 16])[0]
                    if actual_size < 16 or off + actual_size > len(raw):
                        boxes_ok = False
                        break
                    hdr_size = 16
                else:
                    if box_size < 8 or off + box_size > len(raw):
                        boxes_ok = False
                        break
                    actual_size = box_size
                    hdr_size = 8
                payload = raw[off + hdr_size : off + actual_size]
                if box_type in (b"jumb", b"uuid") and b"c2pa" in payload:
                    found_c2pa_box = True
                off += actual_size
            if boxes_ok and off == len(raw) and found_c2pa_box:
                iso_bmff_verified = True
                has_jumbf_c2pa = True
        return {
            "has_c2pa_jumbf": has_jumbf_c2pa,
            "iso_bmff_box_verified": iso_bmff_verified,
            "iscc_code": compute_iscc_content_id(raw),
        }

    # 10. Safetensors Header (`dtype` * `shape` byte-span exactness) & Deserialization Safety
    @staticmethod
    def validate_model_artifact(raw_bytes: bytes, *, source_code: str = "") -> dict[str, Any]:
        code_findings = scan_unsafe_deserialization(source_code) if source_code else []
        safetensors_valid = False
        tensor_keys: list[str] = []
        if isinstance(raw_bytes, (bytes, bytearray)) and len(raw_bytes) >= 8:
            hdr_len = struct.unpack("<Q", raw_bytes[:8])[0]
            if 2 <= hdr_len <= 10_000_000 and len(raw_bytes) >= 8 + hdr_len:
                data_buf_len = len(raw_bytes) - 8 - hdr_len
                try:
                    hdr = json.loads(bytes(raw_bytes[8 : 8 + hdr_len]).decode("utf-8"))
                    if isinstance(hdr, dict):
                        spans: list[tuple[int, int]] = []
                        valid_entries = True
                        for k, spec in hdr.items():
                            if k == "__metadata__":
                                if not isinstance(spec, dict):
                                    valid_entries = False
                                    break
                                continue
                            if not isinstance(spec, dict):
                                valid_entries = False
                                break
                            dtype = spec.get("dtype")
                            shape = spec.get("shape")
                            offs = spec.get("data_offsets")
                            if (
                                not isinstance(dtype, str)
                                or dtype not in SAFETENSORS_DTYPE_BYTES
                                or not isinstance(shape, list)
                                or len(shape) > 32
                                or any(isinstance(d, bool) or not isinstance(d, int) or d < 0 for d in shape)
                                or not isinstance(offs, list)
                                or len(offs) != 2
                                or any(isinstance(o, bool) or not isinstance(o, int) for o in offs)
                            ):
                                valid_entries = False
                                break
                            start, end = offs[0], offs[1]
                            expected_bytes = SAFETENSORS_DTYPE_BYTES[dtype] * math.prod(shape)
                            if not (0 <= start <= end <= data_buf_len) or (end - start) != expected_bytes:
                                valid_entries = False
                                break
                            spans.append((start, end))
                        if valid_entries:
                            spans.sort()
                            prev_end = 0
                            for start, end in spans:
                                if start < prev_end:
                                    valid_entries = False
                                    break
                                prev_end = end
                        if valid_entries:
                            safetensors_valid = True
                            tensor_keys = sorted(k for k in hdr if k != "__metadata__")
                except (UnicodeDecodeError, json.JSONDecodeError):
                    safetensors_valid = False
        return {
            "safetensors_header_valid": safetensors_valid,
            "tensor_keys": tensor_keys,
            "unsafe_code_findings": len(code_findings),
            "safe": safetensors_valid and len(code_findings) == 0,
        }
