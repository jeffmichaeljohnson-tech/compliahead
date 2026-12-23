"""Review completed plain-text publishing drafts against exact account-specific wording."""
from __future__ import annotations

from dataclasses import dataclass

from bootstrap.media_credits import CreditDraft, compose
from bootstrap.release_assets import ReleasePreparationError


@dataclass(frozen=True)
class AttributionCheck:
    status: str
    missing: tuple[str, ...]
    reasons: tuple[str, ...]

    def corrected(self, original: str) -> str:
        if self.status == "review":
            raise ReleasePreparationError(*self.reasons)
        return compose(original, self.missing)


def check_draft(description: str, draft: CreditDraft) -> AttributionCheck:
    """Return missing complete credit blocks. Never infer clearance from draft text."""
    if (type(description) is not str or "\x00" in description or len(description) > 262144
            or not isinstance(draft, CreditDraft)):
        raise ValueError("Check the draft text")
    description.encode("utf-8")
    if draft.status != "prepared" or draft.unresolved or draft.reasons:
        return AttributionCheck("review", (), draft.reasons or ("unresolved",))
    missing = tuple(block for block in dict.fromkeys(draft.credits)
                    if compose(description, (block,)) != description)
    return AttributionCheck("missing" if missing else "present" if draft.credits else "none", missing, ())
