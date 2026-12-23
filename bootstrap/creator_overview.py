"""Session-local project observations. No remote queries, file scans or release decisions."""
from collections import Counter, defaultdict
import time

from apps.autopilot.workspace_scope import load_saved_autopilot_settings
from bootstrap import policy_review
from bootstrap.creator_workflow import guidance
from bootstrap.creator_connections import ROUTES, catalog, YouTubeSignIn
from bootstrap.setup_guide import guide

_LABELS = {item["id"]: item["label"] for item in catalog()}
_ISSUES = {"unavailable", "paused", "stale", "expired", "changed", "review", "failed"}


def _destinations(registry, saved):
    report = registry.background.coverage()
    counts = Counter(provider for provider, _ in saved)
    groups = defaultdict(Counter)
    for provider, state in report.pop("observations"):
        groups[provider][state] += 1
    rows = []
    for provider, count in sorted(counts.items()):
        states = groups[provider]
        if ROUTES[provider] == "reference":
            states = {"reference": count}
        elif not states:
            states = {"unchecked": count}
        if sum(states.values()) != count:
            raise ValueError("Destination selection changed")
        rows.append(dict(label=_LABELS[provider], count=count, states=dict(states)))
    return dict(report, total=len(saved), platforms=rows)


def _youtube(session, saved):
    selected = {account for provider, account in saved if provider == "youtube_studio"}
    if type(session) is not YouTubeSignIn:
        return dict(status="unconfigured", selected=len(selected))
    data = session.coverage(selected)
    if data["status"] in ("live", "simulated"):
        checked = data.get("checked_at")
        if type(checked) is not int or not 0 <= time.time() - checked < 900:
            return dict(status="stale", selected=len(selected))
    return dict(data, selected=len(selected))


def overview(studio):
    root = studio.workspace_root
    registry = studio.connections
    session = studio.youtube
    settings = load_saved_autopilot_settings(root)
    saved = registry.selections()
    setup = guide(root, registry)
    local = _destinations(registry, saved)
    youtube = _youtube(session, saved)
    summary = policy_review.agent_summary(root)
    workflow = guidance(studio, saved, settings)
    if (studio.connections is not registry or studio.youtube is not session
            or saved != registry.selections() or setup["destinations"] != len(saved)
            or settings != load_saved_autopilot_settings(root)):
        raise ValueError("Refresh the project overview")

    monitoring = summary.get("monitoring", {})
    site, federal = (monitoring.get(k, "unavailable") for k in ("website", "federal"))
    credits = summary.get("media_credits", {})
    policy = dict(status=summary["status"], changes=sum(summary.get(k, 0) for k in
                  ("changed_documents", "changed_sources", "guidance_changes", "unavailable_sources")),
                  unsupported=summary.get("unsupported_regions", 0))
    connected_issue = (local["status"] in ("review", "paused", "stale")
                       or local["status"] == "unavailable" and local["checked_at"] is not None)
    live_issue = (any(state in _ISSUES for state in (youtube["status"], site, federal))
                  or youtube["status"] == "live" and youtube["matched"] < youtube["selected"]
                  or monitoring.get("index_gap") or monitoring.get("detached"))
    next_step = setup["next_step"]
    if next_step == "review":
        if {setup["worker"], setup["background"]} & {"error", "stale", "scope_changed", "unknown"}:
            next_step = "worker"
        elif connected_issue:
            next_step = "destinations"
        elif credits.get("review") or credits.get("unavailable"):
            next_step = "credits"
        elif (policy["status"] in ("INCOMPLETE", "UNAVAILABLE", "REVIEW", "NOT_CHECKED")
              or policy["changes"] or policy["unsupported"]):
            next_step = "policy"
        elif live_issue:
            next_step = "monitor"
        elif not saved:
            next_step = "destinations"
    return dict(runtime=setup["runtime"], scope=setup["scope"], scan=setup["scan"], worker=setup["worker"],
                background=setup["background"], sessions=setup["sessions"], next_step=next_step, workflow=workflow,
                destinations=local, credits=credits,
                policy=policy, youtube=youtube, website=site, federal=federal,
                checked_at=int(time.time()), release_check_required=True)
