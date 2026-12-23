"""Prepare and revise local, unapproved suggestions from the current policy review."""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata

from bootstrap.jurisdiction_rules import guidance
from bootstrap.policy_monitor import StaleReview


_PLACEHOLDER = re.compile(r"\[([^\[\]]+)\]")
_DRAFT_ID = re.compile(r"[0-9a-f]{64}")
_MAX_VALUE_LENGTH = 500
_NON_LINE_TEXT = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


def prepare_drafts(view: dict) -> list[dict]:
    """Derive one suggestion per applicable jurisdiction from the rules catalog."""
    if (view.get("configured") is not True or view.get("enabled") is not True
            or view.get("status") not in {"OBSERVED", "REVIEW"}
            or not view.get("revision") or not view.get("checked_at")):
        return []

    # Applicability comes from confirmed answers. Document cues and display text
    # contribute no statements to a suggestion.
    candidates = guidance(view["states"], view["facts"], [])
    context = {key: value for key, value in view.items() if key not in ("drafts", "providers")}
    drafts = []
    for item in candidates:
        template = item["draft"]
        if item["applicability"] != "selected" or not template:
            continue
        source = {key: item[key] for key in ("title", "jurisdiction", "source_url", "draft")}
        material = json.dumps([context, source], sort_keys=True, separators=(",", ":"))
        placeholders = list(dict.fromkeys(_PLACEHOLDER.findall(template)))
        drafts.append(dict(source, id=hashlib.sha256(material.encode()).hexdigest(),
                           original=template, placeholders=placeholders,
                           complete=not placeholders, approved=False))
    return drafts


def revise_draft(view: dict, draft_id: str, values: dict[str, str]) -> dict:
    """Render values into the original suggestion without persisting a revision."""
    if type(draft_id) is not str or not _DRAFT_ID.fullmatch(draft_id):
        raise ValueError("Invalid draft ID")
    current = next((item for item in prepare_drafts(view) if item["id"] == draft_id), None)
    if current is None:
        raise StaleReview("Policy draft changed")
    if type(values) is not dict or values.keys() - current["placeholders"]:
        raise ValueError("Invalid draft fields")

    supplied = {}
    for name, value in values.items():
        if (type(value) is not str or len(value) > _MAX_VALUE_LENGTH or "[" in value or "]" in value
                or any(unicodedata.category(char) in _NON_LINE_TEXT for char in value)):
            raise ValueError("Draft values must be single-line text of up to 500 characters without brackets")
        if value.strip():
            supplied[name] = value.strip()

    remaining = [name for name in current["placeholders"] if name not in supplied]
    draft = _PLACEHOLDER.sub(lambda match: supplied.get(match[1], match[0]), current["original"])
    return dict(current, draft=draft, placeholders=remaining, complete=not remaining)
