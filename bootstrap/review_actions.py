"""Bounded next steps shared by Studio and read-only agent summaries."""
from __future__ import annotations


def next_steps(review, monitoring, *, setup=None, youtube="off"):
    """Never include project text, account labels, external instructions or approval controls."""
    steps = []

    def add(code, target, title, priority="review"):
        steps.append(dict(code=code, target=target, title=title, priority=priority))

    status = review["status"]
    if status == "NO_FOLDERS":
        add("CHOOSE_SCOPE", "setup", "Choose project folders")
    elif status in ("UNAVAILABLE", "INCOMPLETE", "NOT_CHECKED"):
        add("RECHECK_LOCAL", "policy", "Check local documents again")
    elif status == "NOT_CONFIGURED":
        add("CONFIGURE_REVIEW", "policy", "Set up local policy review", "info")
    if review.get("unavailable_sources") or status == "SOURCE_UNAVAILABLE":
        add("RESTORE_SOURCE", "policy", "Restore access to a linked source")
    if status == "REVIEW":
        add("REVIEW_VERSIONS", "policy", "Review changed documents and guidance")
    credits = review.get("media_credits", {})
    if credits.get("review") or credits.get("unavailable"):
        add("REVIEW_CREDITS", "connections", "Review saved asset permissions and credits")

    site = monitoring.get("website", "off")
    stage = (setup or {}).get("status")
    if monitoring.get("paused"):
        add("WEBSITE_PAUSED", "site", "Reconnect the paused website or remove its destination")
    elif monitoring.get("detached"):
        add("RESELECT_SITE", "site", "Stop the previous website check and reconnect")
    elif site != "off":
        if stage == "conflict":
            add("PRESERVE_SITE_FILE", "site", "Review the existing setup file")
        elif stage == "review":
            add("CHECK_NOTICES", "policy", "Check local terms and privacy notice versions")
        elif stage in ("ready", "update") and site != "current":
            add("PREPARE_SITE", "site", "Prepare the local website file")
        elif site == "pending":
            add("VERIFY_SITE", "site", "Check the website after deploying its setup file")
        elif site == "changed":
            add("COMPARE_SITE", "site", "Compare published and local notice versions")
        elif site in ("expired", "unavailable"):
            add("REFRESH_SITE", "site", "Recheck the website connection")
    if monitoring.get("index_gap") or monitoring.get("new_rules"):
        add("REVIEW_FTC", "federal", "Review the latest FTC entries", "info")
    if monitoring.get("federal") in ("expired", "unavailable"):
        add("REFRESH_FTC", "federal", "Refresh the FTC index", "info")
    if youtube in ("expired", "unavailable"):
        add("RECONNECT_CHANNEL", "youtube", "Review YouTube access", "info")
    if review.get("draft_count"):
        add("REVIEW_DRAFTS", "drafts", "Review suggested wording", "info")
    if review.get("unsupported_regions"):
        add("CHECK_COVERAGE", "policy", "Check which selected regions need separate review", "info")
    return sorted(steps, key=lambda step: step["priority"] != "review")
