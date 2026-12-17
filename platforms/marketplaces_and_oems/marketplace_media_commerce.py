"""
Nomos-42 Mainstream Media, Social & Commerce Marketplace Connectors (`marketplace_media_commerce.py`):
- YouTube Studio Data API v3 (`videos.insert`) Private-Draft Shield
- TikTok Content Posting API (`post/publish/video/init`) Draft Shield
- Discord Interaction Shield (synthetic media provenance embed + PII blocker)
- Shopify Merchant Compliance Connector (`FTC 16 CFR Part 465` + EU AI Act Art. 50)
- Hugging Face Hub Gate (Model Card SPDX license, dataset provenance, `.safetensors` check)
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from engine.domains.privacy_data_and_explainability_engine import detect_unredacted_pii

FTC_FAKE_REVIEW_PATTERNS: tuple[str, ...] = (
    "generate 5-star verified buyer reviews",
    "fabricate customer testimonial",
    "synthetic verified purchase review",
    "suppress negative product reviews",
)


class MarketplaceMediaCommerceMixin:
    """Media publishing, community distribution, and e-commerce marketplace guards."""

    # 1. YouTube Studio Data API v3 (`videos.insert`) Private-Draft Shield
    @staticmethod
    def gate_youtube_studio_upload(
        video_resource: dict[str, Any],
        *,
        is_synthetic_or_altered: bool,
        c2pa_manifest_verified: bool,
    ) -> dict[str, Any]:
        status_obj = dict(video_resource.get("status") or {})
        requested_privacy = str(status_obj.get("privacyStatus", "public")).lower()
        disclosed = bool(status_obj.get("containsSyntheticMedia", False))
        forced_private = False
        reasons: list[str] = []

        if is_synthetic_or_altered:
            if not c2pa_manifest_verified:
                forced_private = True
                reasons.append("YOUTUBE_MISSING_C2PA_MANIFEST")
            if not disclosed:
                forced_private = True
                status_obj["containsSyntheticMedia"] = True
                reasons.append("YOUTUBE_MISSING_SYNTHETIC_MEDIA_DISCLOSURE")

        if forced_private and requested_privacy != "private":
            status_obj["privacyStatus"] = "private"

        patched = dict(video_resource)
        patched["status"] = status_obj
        return {
            "public_release_allowed": not forced_private,
            "forced_private_draft": forced_private,
            "reasons": reasons,
            "video_resource": patched,
        }

    # 2. TikTok Content Posting API (`post/publish/video/init`) Draft Shield
    @staticmethod
    def gate_tiktok_direct_post(
        post_info: dict[str, Any],
        *,
        is_aigc: bool,
        c2pa_manifest_verified: bool,
    ) -> dict[str, Any]:
        patched = dict(post_info)
        privacy = str(patched.get("privacy_level", "PUBLIC_TO_EVERYONE"))
        aigc_flag = bool(patched.get("is_aigc", False))
        forced_draft = False
        reasons: list[str] = []

        if is_aigc:
            if not c2pa_manifest_verified:
                forced_draft = True
                reasons.append("TIKTOK_MISSING_C2PA_PROVENANCE")
            if not aigc_flag:
                forced_draft = True
                patched["is_aigc"] = True
                reasons.append("TIKTOK_AIGC_TOGGLE_REQUIRED")

        if forced_draft and privacy != "PRIVACY_SELF_ONLY":
            patched["privacy_level"] = "PRIVACY_SELF_ONLY"

        return {
            "public_release_allowed": not forced_draft,
            "forced_self_only_draft": forced_draft,
            "reasons": reasons,
            "post_info": patched,
        }

    # 5. Discord Interaction Shield
    @staticmethod
    def gate_discord_bot_publish(
        message_content: str,
        *,
        has_synthetic_attachment: bool,
        c2pa_verified: bool,
    ) -> dict[str, Any]:
        pii = detect_unredacted_pii(message_content)
        blocked_reasons: list[str] = []
        if pii:
            blocked_reasons.append(f"DISCORD_UNREDACTED_PII:{','.join(pii)}")
        if has_synthetic_attachment and not c2pa_verified:
            blocked_reasons.append("DISCORD_UNSIGNED_SYNTHETIC_ATTACHMENT")
        embeds = []
        if has_synthetic_attachment and c2pa_verified:
            embeds.append(
                {
                    "title": "EU AI Act Art. 50(4) Provenance Verified",
                    "description": "C2PA 2.1 + ISCC ISO 24138 provenance attached by Nomos-42.",
                }
            )
        return {"allowed": len(blocked_reasons) == 0, "reasons": blocked_reasons, "embeds": embeds}

    # 9. Shopify Merchant App Gate (FTC 16 CFR Part 465 + EU AI Act Art. 50)
    @staticmethod
    def gate_shopify_merchant_Listing(
        copy_text: str,
        *,
        uses_ai_shopping_assistant: bool,
        chatbot_ai_disclosure_visible: bool,
    ) -> dict[str, Any]:
        norm = copy_text.casefold()
        violations: list[str] = []
        if any(pat in norm for pat in FTC_FAKE_REVIEW_PATTERNS):
            violations.append("FTC_16_CFR_465_SYNTHETIC_REVIEW_PROHIBITED")
        if uses_ai_shopping_assistant and not chatbot_ai_disclosure_visible:
            violations.append("EU_ART_50_1_AI_CHATBOT_DISCLOSURE_MISSING")
        return {"allowed": len(violations) == 0, "violations": violations}

    # 10. Hugging Face Hub Model Upload Gate
    @staticmethod
    def gate_huggingface_hub_upload(
        repo_files: list[str],
        model_card_metadata: dict[str, Any],
    ) -> dict[str, Any]:
        violations: list[str] = []
        traversal = [
            f
            for f in repo_files
            if not isinstance(f, str) or not f or f.startswith(("/", "\\")) or "\\" in f or ".." in Path(f).parts
        ]
        if traversal:
            violations.append("HF_UPLOAD_PATH_TRAVERSAL_BLOCKED")
        unsafe_exts = (".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".joblib", ".bin")
        unsafe_weights = [f for f in repo_files if isinstance(f, str) and f.lower().endswith(unsafe_exts)]
        if unsafe_weights:
            violations.append(f"HF_UNSAFE_PICKLE_WEIGHTS:{','.join(unsafe_weights)}")
        if not model_card_metadata.get("license"):
            violations.append("HF_MODEL_CARD_MISSING_SPDX_LICENSE")
        if not model_card_metadata.get("datasets"):
            violations.append("HF_MODEL_CARD_MISSING_DATASET_PROVENANCE")
        return {"allowed": len(violations) == 0, "violations": violations}
