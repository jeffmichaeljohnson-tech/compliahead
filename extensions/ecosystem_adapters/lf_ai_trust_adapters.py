"""
Pure-stdlib metric and schema adapters for the LF AI & Data ecosystem.

- disparate_impact(): selection-rate ratio min/max (the AIF360 "disparate impact" metric) with
  the four-fifths threshold.
- split_conformal_interval(): split-conformal prediction interval (the method UQ360 and
  MAPIE-style tools implement): q = ceil((n+1)(1-alpha))-th smallest absolute residual.
- counterfactual_delta(): formats an original vs counterfactual feature set (as produced by
  AIX360 or DiCE) into a feature-level delta and a plain-language sentence.
- verify_purge_receipt(): checks that a cross-store erasure receipt covers every required store
  with a purge flag and a SHA-256 evidence digest. It checks the receipt's structure only; it
  cannot observe whether Milvus, Feast or model weights were actually purged.
"""

from __future__ import annotations

import math
import re
from typing import Any

from extensions import require_enabled

_PACK = "extensions.ecosystem_adapters"

DEFAULT_PURGE_STORES: tuple[str, ...] = (
    "subject_dek_vault",
    "milvus_vector_index",
    "feast_feature_store",
    "checkpoint_weights",
)
_SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")


def disparate_impact(selection: dict[str, tuple[int, int]], threshold: float = 0.8) -> dict[str, Any]:
    """`selection` maps group -> (selected, total). Returns rates, ratio and four-fifths result."""
    require_enabled(_PACK)
    if len(selection) < 2:
        raise ValueError("at least two groups are required")
    rates: dict[str, float] = {}
    for group, (selected, total) in sorted(selection.items()):
        if total <= 0 or not 0 <= selected <= total:
            raise ValueError(f"invalid counts for group '{group}'")
        rates[group] = selected / total
    hi_group = max(rates, key=lambda g: (rates[g], g))
    lo_group = min(rates, key=lambda g: (rates[g], g))
    if rates[hi_group] == 0.0:
        return {"rates": rates, "ratio": None, "passes_threshold": None, "reason": "all selection rates are zero"}
    ratio = rates[lo_group] / rates[hi_group]
    return {
        "rates": rates,
        "highest_rate_group": hi_group,
        "lowest_rate_group": lo_group,
        "ratio": ratio,
        "threshold": threshold,
        "passes_threshold": ratio >= threshold,
    }


def split_conformal_interval(
    calibration_residuals: list[float], point_prediction: float, alpha: float = 0.1
) -> dict[str, Any]:
    """Split-conformal interval with finite-sample correction; marginal coverage >= 1 - alpha."""
    require_enabled(_PACK)
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    scores = sorted(abs(float(r)) for r in calibration_residuals)
    n = len(scores)
    if n == 0:
        raise ValueError("calibration_residuals must not be empty")
    k = math.ceil((n + 1) * (1.0 - alpha))
    if k > n:
        return {
            "lower": -math.inf,
            "upper": math.inf,
            "quantile": math.inf,
            "n_calibration": n,
            "note": f"n={n} too small for alpha={alpha}; interval is unbounded",
        }
    q = scores[k - 1]
    return {
        "lower": point_prediction - q,
        "upper": point_prediction + q,
        "quantile": q,
        "n_calibration": n,
        "target_coverage": 1.0 - alpha,
    }


def counterfactual_delta(
    original: dict[str, Any],
    counterfactual: dict[str, Any],
    original_outcome: str,
    counterfactual_outcome: str,
) -> dict[str, Any]:
    """Feature-level delta between an input and its counterfactual, plus a plain-language explanation."""
    require_enabled(_PACK)
    changed = [
        {"feature": key, "from": original.get(key), "to": counterfactual.get(key)}
        for key in sorted(set(original) | set(counterfactual))
        if original.get(key) != counterfactual.get(key)
    ]
    if changed:
        clauses = ", ".join(f"{c['feature']} had been {c['to']!r} instead of {c['from']!r}" for c in changed)
        text = f"If {clauses}, the outcome would have been {counterfactual_outcome!r} instead of {original_outcome!r}."
    else:
        text = "The counterfactual is identical to the original input; no explanation can be derived."
    return {
        "changed_features": changed,
        "outcome_changed": original_outcome != counterfactual_outcome,
        "explanation_text": text,
    }


def verify_purge_receipt(
    receipt: dict[str, Any], required_stores: tuple[str, ...] = DEFAULT_PURGE_STORES
) -> dict[str, Any]:
    """Each store entry must be {"purged": True, "evidence_sha256": <64 hex>}. Structure check only."""
    require_enabled(_PACK)
    if not isinstance(receipt, dict):
        raise TypeError("receipt must be a dict")
    missing: list[str] = []
    not_purged: list[str] = []
    bad_evidence: list[str] = []
    for store in required_stores:
        entry = receipt.get(store)
        if not isinstance(entry, dict):
            missing.append(store)
            continue
        if entry.get("purged") is not True:
            not_purged.append(store)
        if not _SHA256_RE.fullmatch(str(entry.get("evidence_sha256", ""))):
            bad_evidence.append(store)
    return {
        "structurally_complete": not (missing or not_purged or bad_evidence),
        "missing_stores": missing,
        "stores_not_marked_purged": not_purged,
        "stores_with_invalid_evidence_digest": bad_evidence,
        "scope_note": "Receipt structure only; purge in the underlying stores is not observed.",
    }
