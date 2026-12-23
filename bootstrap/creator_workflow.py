"""Local guidance and explicit, read-only refresh of previously authorized sources."""
from __future__ import annotations

from hashlib import sha256
import json
import time

from apps.autopilot import live_monitor
from apps.autopilot.workspace_scope import load_saved_autopilot_settings
from bootstrap import monitor_settings as settings
from bootstrap.creator_connections import YouTubeSignIn
from bootstrap.creator_pilot import observations
from bootstrap.policy_monitor import StaleReview


class SelectionChanged(ValueError):
    """Discard the displayed plan when scope, selections or authorization change."""


def _context(studio, saved, config, state):
    session = studio.youtube
    generation, active = session.workflow_context() if type(session) is YouTubeSignIn else (None, False)
    channels = frozenset(key for provider, key in saved if provider == "youtube_studio")
    sites = sum(provider == "website" for provider, _ in saved)
    site = state["site"]
    targets = []
    if config["configured"]:
        if active and channels:
            targets.append("youtube")
        if (site and site["verified"] and site["status"] != "off"
                and config["watch_scope"] == "all_files"
                and saved.get(("website", site["origin"])) == site["selection"]):
            targets.append("website")
    # The revision binds refresh to what was shown, never to a client-supplied URL.
    values = [sorted(saved.items()), config, generation, state["revision"], targets]
    revision = sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()
    plan = dict(revision=revision, targets=targets, channels=len(channels), websites=sites,
                website_verified="website" in targets, website_pending=bool(
                    site and site["status"] != "off" and not site["verified"]))
    return plan, channels, generation


def guidance(studio, saved, config):
    """Reading the dashboard cannot start a network check."""
    try:
        state = settings.load(studio.workspace_root)
        return _context(studio, saved, config, state)[0]
    except (ValueError, OSError, TypeError, RecursionError):
        return None


def check_sources(studio, revision):
    """One explicit action, independent results, no new grants or release decisions."""
    root, registry, session = studio.workspace_root, studio.connections, studio.youtube
    saved = registry.selections()
    config = load_saved_autopilot_settings(root)
    state = settings.load(root)
    plan, channels, generation = _context(studio, saved, config, state)
    if not plan["targets"] or revision != plan["revision"]:
        raise SelectionChanged()

    def ensure_current():
        if (studio.workspace_root != root or studio.connections is not registry or studio.youtube is not session
                or registry.selections() != saved or load_saved_autopilot_settings(root) != config
                or settings.load(root)["revision"] != state["revision"]
                or _context(studio, saved, config, state)[0] != plan):
            raise SelectionChanged()

    results = {}
    manifest_received = False
    if "youtube" in plan["targets"]:
        ensure_current()
        report = session.check_access(channels, expected_session=generation)
        # Only a transport-confirmed response may carry a channel count.
        if report["source"] in ("youtube_api", "simulated"):
            results["youtube"] = dict(source=report["source"], status=report["status"],
                                      selected=len(channels), matched=report["matched"])
        else:
            results["youtube"] = dict(source="unavailable", status=report["status"])
    if "website" in plan["targets"]:
        ensure_current()
        if not live_monitor._due(state["site"], manual=True):
            results["website"] = dict(status="cooldown")
        else:
            results["website"], state, manifest_received = _website(root, state)
            updated_plan, _, latest = _context(studio, saved, config, state)
            if generation != latest or plan["targets"] != updated_plan["targets"]:
                raise SelectionChanged()
            plan = updated_plan
    ensure_current()
    return dict(results=results, checked_at=int(time.time()), revision=plan["revision"],
                observations=observations(results, manifest_received=manifest_received),
                release_check_required=True)


def _website(root, state):
    try:
        updated, received = live_monitor.check_observed(root, state, "site", manual=True)
    except StaleReview as error:
        raise SelectionChanged() from error
    except (OSError, ValueError, RecursionError):
        return dict(status="unavailable"), state, False
    return dict(status=updated["site"]["status"]), updated, received
