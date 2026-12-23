"""Deterministic credit drafts. A credit alone never establishes permission."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import re
import unicodedata

from bootstrap.release_assets import EvidenceIndex, EvidenceStatus, ReleasePreparationError


def _credit(text):
    if not text or not text.strip():
        return ""
    if (len(text) > 8192 or any(unicodedata.category(c) in {"Cc", "Cf", "Cs", "Zl", "Zp"}
                                 and c not in "\r\n\t" for c in text)):
        raise ReleasePreparationError("credit_text_review")
    return text


def compose(description, credits):
    """Keep the original unchanged and append each distinct credit as a whole block."""
    if type(description) is not str:
        raise ReleasePreparationError("description_required")
    result = description
    for text in dict.fromkeys(credits):
        block = _credit(text)
        if not block or re.search(r"(?:^|\n)" + re.escape(block.replace("\r\n", "\n")) + r"(?=\n|$)",
                                  result.replace("\r\n", "\n")):
            continue
        result += ("\n\n" if result else "") + block
    return result


@dataclass(frozen=True)
class CreditDraft:
    status: str
    credits: tuple[str, ...]
    unresolved: int
    reasons: tuple[str, ...]

    def render(self, original=""):
        if self.status != "prepared":
            raise ReleasePreparationError(*self.reasons)
        return compose(original, self.credits)


def prepare_credits(index: EvidenceIndex, digests, *, destination, account, route, now=None):
    """A preview of exact wording for unmodified inputs. Never a publication decision."""
    now = now or datetime.now(timezone.utc)
    if (not isinstance(digests, tuple) or not 1 <= len(digests) <= 32 or
            any(type(d) is not str or not re.fullmatch("[a-f0-9]{64}", d) for d in digests)
            or len(set(digests)) != len(digests) or now.utcoffset() is None):
        raise ValueError("Choose distinct media fingerprints and an aware time")
    credits, reasons = [], []
    for digest in digests:
        evidence = index.match(digest, route, destination=destination, account=account)
        if evidence.status in {EvidenceStatus.UNRESOLVED, EvidenceStatus.CONFLICT}:
            reasons.append(evidence.status.value)
        elif evidence.expires_at and evidence.expires_at <= now:
            reasons.append("evidence_expired")
        elif not evidence.reference.strip() or route not in evidence.uses:
            reasons.append("evidence_required")
        elif evidence.requires_attribution and not (evidence.attribution or "").strip():
            reasons.append("attribution_required")
        else:
            try:
                wording = _credit(evidence.attribution)
                if wording and wording not in credits:
                    credits.append(wording)
            except ReleasePreparationError:
                reasons.append("credit_text_review")
    if reasons:
        return CreditDraft("review", (), len(reasons), tuple(dict.fromkeys(reasons)))
    return CreditDraft("prepared", tuple(credits), 0, ())
