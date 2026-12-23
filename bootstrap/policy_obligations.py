"""Translate authorized local policy observations into scoped review actions.

A saved observation cannot authorize an export. Live handoff still checks the
current document set, linked sources, monitor state and host evidence.
"""
from collections import defaultdict
from pathlib import Path

from bootstrap import monitor_settings, policy_review as review, policy_sources as sources
from bootstrap.creator_connections import ROUTES, catalog
from bootstrap.policy_monitor import compare_documents, policy_location

_ACTIONS = {
    "attribution": "Compare the required credit wording and placement with the media draft.",
    "commercial_use": "Confirm the intended commercial use is covered by the current permission.",
    "distribution": "Compare the intended channels and redistribution rights with the permission.",
    "data_categories": "Compare the described data categories with the data the project uses.",
    "effective_date": "Check which version applies on the intended release date.",
    "opt_out_signal": "Review how the project handles opt-out signals.",
}
_KINDS = {"terms": "Terms", "privacy": "Privacy notice", "subprocessors": "Subprocessors"}
_LABELS = {row["id"]: row["label"] for row in catalog()}
_ERRORS = (OSError, TypeError, ValueError, LookupError, RecursionError, OverflowError)


def observations(root):
    """Read metadata only. An old scope cannot supply document details for a new one."""
    scope, state = review._scope(root), review._stored(root)
    if scope is None:
        return "no_folders", state, [], []
    if not state:
        return "not_configured", None, [], []
    if not review._matches(state, scope) or not state["checked_at"]:
        return "not_checked", state, [], []
    if state["incomplete"]:
        return "incomplete", state, [], []
    docs = []
    for path, digest in sorted(state["latest"].items()):
        kind, provider = policy_location(path)
        docs.append(dict(kind=kind, provider=provider, path=path, sha256=digest,
                         topics=state.get("topics", {}).get(path, [])))
    links = []
    for entry in state.get("sources", []):
        # A disabled local link remains a hold without exposing its old path or topics.
        allowed = "sequence" in entry or sources._allowed(scope, entry["path"])
        status = sources.status(entry) if allowed else "unavailable"
        links.append(dict(kind=entry["kind"], target=entry["target"], event=status,
                          topics=entry["topics"] if status != "unavailable" else []))
    return "observed", state, compare_documents(state["baseline"], docs), links


def _steps(kind, event, topics):
    if event == "unavailable":
        return ["Refresh the authorized connector or restore access to the local copy."]
    if event == "removed":
        return ["Confirm whether this notice was retired or replaced before reviewing the change."]
    if event == "unchanged":
        return []
    steps = [_ACTIONS[key] for key in sorted(topics)]
    if not steps:
        steps.append({"terms": "Review current terms for the planned use.",
                      "privacy": "Compare the notice with the current data practices.",
                      "subprocessors": "Compare the listed service providers with those in use."}[kind])
    return steps


def _collect(docs, links):
    """Group repeated cues without dropping changes that have no recognizable keywords."""
    groups = {}
    holds = defaultdict(set)
    for origin, entries in (("document", docs), ("linked", links)):
        for item in entries:
            kind, event = item["kind"], item["event"]
            if kind == "regulation":
                continue  # handled by jurisdiction_coverage
            target = item["provider"] if origin == "document" else item["target"]
            if target and target not in ROUTES:
                target = "unidentified"
            name = _LABELS.get(target, "All destinations" if not target else "Unrecognized destination")
            row = groups.setdefault((target, kind, event),
                dict(target=target, label=name, kind=_KINDS[kind], event=event, count=0, topics=set()))
            row["count"] += 1
            row["topics"].update(item["topics"])
            if event != "unchanged":
                code = ("CHECK_POLICY_VERSION" if origin == "document" else
                        "CHECK_SOURCE_UNAVAILABLE" if event == "unavailable" else "CHECK_SOURCE_VERSION")
                for provider in ([target] if target in ROUTES else ROUTES):
                    holds[provider].add(code)
    rows = []
    for (target, kind, event), row in sorted(groups.items(), key=lambda pair: (
            pair[0][2] == "unchanged", pair[0][2] != "unavailable", pair[0])):
        row["actions"] = _steps(kind, event, row.pop("topics"))
        if target == "unidentified" and row["actions"]:
            row["actions"].insert(0, "Check the platform folder name. This change affects all destinations.")
        rows.append(row)
    return rows, holds


def snapshot(root: Path) -> dict:
    """No policy text, file paths or account names in the creator overview."""
    try:
        status, state, docs, links = observations(root)
        rows, holds = _collect(docs, links)
        checked = state["checked_at"] if status == "observed" else None
        if state and status != "observed":
            for name in ROUTES:
                holds[name].add("CHECK_POLICY_SCOPE")
        site, _ = monitor_settings.website_check(root, "website", state["latest"] if checked else {})
        if site:
            holds["website"].add(site)
        if holds and status in ("observed", "not_configured"):
            status = "review"
        version = state["revision"] if state else None
    except _ERRORS:
        status, checked, version, rows = "unavailable", None, None, []
        holds = {p: {"CHECK_POLICY_UNAVAILABLE"} for p in ROUTES}
    flags = {key: sorted(values) for key, values in sorted(holds.items())}
    summary = dict(copies=sum(row["count"] for row in rows),
                   pending=sum(row["count"] for row in rows if row["event"] != "unchanged"),
                   unavailable=sum(row["count"] for row in rows if row["event"] == "unavailable"),
                   affected=len(flags))
    return dict(status=status, checked_at=checked, rows=rows, summary=summary, holds=flags,
                revision=review._hash([version, status, rows, flags]))


def recheck(root: Path, destination: str, account: str | None = None) -> tuple[str, ...]:
    """Obtain fresh, destination-bound checks. An empty result cannot authorize release."""
    if ROUTES.get(destination) not in ("website", "video"):
        return ("REFERENCE_ONLY",)
    try:
        scope = review._scope(root)
        if not scope or scope["mode"] != "all_files":
            return ("CHECK_POLICY_SCOPE",)
        _, checks = review.release_context(root, destination, ROUTES[destination], account=account, handoff=True)
        if review._scope(root) != scope:
            return ("CHECK_POLICY_SCOPE",)
        return tuple(dict.fromkeys(checks))
    except review.StaleReview:
        return ("CHECK_POLICY_VERSION",)
    except _ERRORS:
        return ("CHECK_POLICY_UNAVAILABLE",)
