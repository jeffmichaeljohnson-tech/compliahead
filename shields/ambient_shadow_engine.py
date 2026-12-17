"""
Nomos-42 Phase 6 Pillar 4: 10-Plane Inescapable Omni-Shadow Engine (F42..F49).

Facade re-exporting media fingerprinting, NLE hotswapping, and shadow correlation primitives.
"""

from __future__ import annotations

from shields.media_fingerprints import (
    AI_ENDPOINT_SNI_SUFFIXES,
    NON_COMMERCIAL_LICENSES,
    PrivacyFirewallFilter,
    compute_dct_phash64,
    compute_mirror_invariant_iscc,
    match_mirror_invariant_iscc,
    sample_sparse_video_iframes,
)
from shields.timeline_and_shadow_planes import (
    correlate_shadow_planes,
    hotswap_nle_timeline_assets,
    verify_subscription_time_travel,
)

inferred_anger_or_yelling: bool = False

__all__ = [
    "AI_ENDPOINT_SNI_SUFFIXES",
    "NON_COMMERCIAL_LICENSES",
    "PrivacyFirewallFilter",
    "compute_dct_phash64",
    "compute_mirror_invariant_iscc",
    "correlate_shadow_planes",
    "hotswap_nle_timeline_assets",
    "inferred_anger_or_yelling",
    "match_mirror_invariant_iscc",
    "sample_sparse_video_iframes",
    "verify_subscription_time_travel",
]
