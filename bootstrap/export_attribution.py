"""Produce local credit files from a prepared, destination-specific draft."""
from __future__ import annotations

from html import escape

from bootstrap.draft_attribution import check_draft
from bootstrap.media_credits import CreditDraft, _credit
from bootstrap.release_assets import ATTRIBUTION_FILENAME, HTML_CREDIT_FILENAME, ReleasePreparationError


def website_fragment(credit: str) -> str:
    """Preserve visible whitespace and Unicode when pasted into an HTML text context."""
    # A span keeps a leading newline from being discarded by the pre element.
    # Numeric references preserve returns and non-ASCII characters across encodings.
    escaped = escape(credit, quote=True).replace("\r", "&#13;")
    text = escaped.encode("ascii", "xmlcharrefreplace").decode("ascii")
    return f'<pre class="media-credit"><span>{text}</span></pre>'


def render_outputs(route: str, original: str, draft: CreditDraft) -> dict[str, str]:
    """Return ready-to-place text for one selection. Never infer timing or grant permission."""
    if (type(route) is not str or route not in ("website", "video") or type(draft) is not CreditDraft
            or draft.status != "prepared" or type(draft.unresolved) is not int or draft.unresolved != 0
            or draft.reasons != ()
            or type(draft.credits) is not tuple or len(draft.credits) > 32
            or any(type(block) is not str or not _credit(block) for block in draft.credits)):
        raise ReleasePreparationError("credit_text_review")
    check = check_draft(original, draft)
    if not draft.credits:
        return {}
    plain = draft.render()
    if len(plain) > 262144:
        raise ReleasePreparationError("credit_text_review")
    files = {ATTRIBUTION_FILENAME: plain}
    if route == "website":
        files[HTML_CREDIT_FILENAME] = website_fragment(plain)
    else:
        caption = check.corrected(original)
        if len(caption) > 262144:
            raise ReleasePreparationError("description_required")
        files["VIDEO-CAPTION.txt"] = caption
    return files
