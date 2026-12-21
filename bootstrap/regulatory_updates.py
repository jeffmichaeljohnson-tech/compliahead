"""Version the installed guidance relevant to a project. No remote code or rules are loaded."""
from __future__ import annotations

from dataclasses import asdict
from hashlib import sha256
import json
import re

from bootstrap import jurisdiction_rules as rules


def selected_regions(states):
    return [{"id": "US", "label": "United States"}] + [
        {"id": code, "label": rules.STATE_NAMES[code]} for code in sorted(set(states) & rules.COVERED)
    ]


def _key(topic):
    return topic.jurisdiction + "." + topic.fact


def versions(states):
    """Include unanswered questions. Changing applicability guidance can matter to a previous No."""
    selected = set(states) | {"US"}
    result = {}
    for item in rules.TOPICS:
        if item.jurisdiction not in selected:
            continue
        key = _key(item)
        if key in result:
            raise ValueError("Repeated guidance identifier")
        descriptor = [asdict(item), rules._DRAFTS[item.fact],
                      rules.required_checks([], dict(rules.DEFAULT_FACTS, **{item.fact: True}), "website"),
                      rules.required_checks([], dict(rules.DEFAULT_FACTS, **{item.fact: True}), "video")]
        result[key] = sha256(json.dumps(descriptor, sort_keys=True).encode()).hexdigest()
    return result


def validate_versions(value):
    if (type(value) is not dict or len(value) > 256 or
            any(not re.fullmatch(r"[A-Z]{2}\.[a-z_]{1,64}", key) or type(digest) is not str
                or not re.fullmatch("[0-9a-f]{64}", digest) for key, digest in value.items())):
        raise ValueError("Invalid rule snapshot")


def baseline(prior, states):
    """A creator's first selection starts tracking the installed edition for that region."""
    current = versions(states)
    if not prior or "rules" not in prior:
        return current
    selected = set(states) | {"US"}
    added = selected - set(prior["states"]) - {"US"}
    result = {k: d for k, d in prior["rules"].items() if k[:2] in selected}
    result.update({k: d for k, d in current.items() if k[:2] in added})
    return result


def changes(state):
    current = versions(state["states"])
    previous = state.get("rules", current)
    index = {_key(item): item for item in rules.TOPICS}
    updates = []
    for key in sorted(previous.keys() | current.keys()):
        if previous.get(key) == current.get(key):
            continue
        item = index.get(key)
        updates.append(dict(jurisdiction=key[:2], title=item.source_label if item else key,
                            status="removed" if key not in current else "new" if key not in previous else "changed",
                            source_url=item.source_url if item else "", prior=previous.get(key), latest=current.get(key)))
    return updates


def applies(region, destination):
    if region == "US" or not destination:
        return True
    # A standalone CLI may have no provider registry. Separate website guidance
    # only when the host recognizes a video route.
    try:
        from bootstrap.creator_connections import ROUTES
    except ModuleNotFoundError as exc:
        if exc.name not in {"bootstrap.creator_connections", "platforms"}:
            raise
        return True
    return ROUTES.get(destination) != "video"


def relevant(state, destination):
    return {key: digest for key, digest in versions(state["states"]).items() if applies(key[:2], destination)}
