"""One explicit, read-only connector check. Report counts without account details."""
from __future__ import annotations

import time

from bootstrap.creator_connections import YouTubeSignIn
from bootstrap.monitor_preferences import identity


def local_report(registry):
    """Share the local identity checks between Studio discovery and health reports."""
    source = registry.source
    if source is None or getattr(source, "local_only", False) is not True:
        return None
    simulated = getattr(source, "simulated", False) is True
    context = identity(source)
    if context is None:
        return None
    entries = registry.host_entries(source)
    if (registry.source is not source or getattr(source, "local_only", False) is not True
            or simulated != (getattr(source, "simulated", False) is True)
            or context != identity(source)
            or any((row.project, row.actor) != context[1:] for row in entries.values())):
        raise ValueError("Account context changed")
    return context, simulated, entries


def _local(registry, saved):
    report = local_report(registry)
    if report is None:
        return dict(source="unavailable", status="unconfigured")
    _, simulated, entries = report
    now = time.time()
    active = {key for key, row in entries.items() if row.expires > now and row.permission != "revoked"}
    matched = active.intersection(saved)
    expired = sum(key in saved and row.expires <= now and row.permission != "revoked"
                  for key, row in entries.items())
    revoked = sum(key in saved and row.permission == "revoked" for key, row in entries.items())
    status = "missing" if len(matched) < len(saved) else "reported" if active else "empty"
    return dict(source="simulated" if simulated else "local_report", status=status,
                count=len(active), selected=len(saved), matched=len(matched),
                expired=expired, revoked=revoked)


def connector_check(studio, target):
    """Use a fresh local report or the user's existing monitored YouTube session."""
    registry = studio.connections
    try:
        saved = registry.selections()
        if target == "local":
            report = _local(registry, saved)
        elif target == "youtube" and type(studio.youtube) is YouTubeSignIn:
            session = studio.youtube
            selected = frozenset(account for provider, account in saved if provider == "youtube_studio")
            report = session.check_access(selected)
            if studio.youtube is not session:
                raise ValueError("Session changed")
        else:
            report = dict(source="unavailable", status="unconfigured")
        if registry.selections() != saved or registry is not studio.connections:
            raise ValueError("Selection changed")
    except Exception:
        report = dict(source="unavailable", status="unavailable")
    return dict(report, checked_at=int(time.time()))
