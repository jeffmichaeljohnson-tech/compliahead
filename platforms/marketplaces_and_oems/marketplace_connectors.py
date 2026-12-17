"""
Nomos-42 10 Mainstream Marketplace Connectors Facade (`marketplace_connectors.py`):
Unifies `MarketplaceMediaCommerceMixin` (YouTube, TikTok, Discord, Shopify, Hugging Face) and
`MarketplaceCollabWebhooksMixin` (Slack, GitHub SARIF, Notion RoPA, Linear, Zapier/Make/n8n).
"""

from __future__ import annotations

from pathlib import Path

from engine import WORKSPACE_ROOT
from engine.policy_gate import PolicyGate

from platforms.marketplaces_and_oems.marketplace_collab_webhooks import (
    MAX_WEBHOOK_SCRUB_DEPTH,
    MarketplaceCollabWebhooksMixin,
)
from platforms.marketplaces_and_oems.marketplace_media_commerce import (
    FTC_FAKE_REVIEW_PATTERNS,
    MarketplaceMediaCommerceMixin,
)

__all__ = [
    "FTC_FAKE_REVIEW_PATTERNS",
    "MAX_WEBHOOK_SCRUB_DEPTH",
    "MarketplaceCollabWebhooksMixin",
    "MarketplaceConnectorsHub",
    "MarketplaceMediaCommerceMixin",
]


class MarketplaceConnectorsHub(MarketplaceMediaCommerceMixin, MarketplaceCollabWebhooksMixin):
    """Unified governance adapter across all 10 mainstream distribution & collaboration marketplaces."""

    def __init__(self, workspace_root: Path | None = None) -> None:
        self.workspace_root = Path(workspace_root or WORKSPACE_ROOT).resolve()
        self.gate = PolicyGate(self.workspace_root)
