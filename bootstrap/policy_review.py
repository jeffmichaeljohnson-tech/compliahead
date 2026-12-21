"""Scoped local document monitoring, review receipts and destination-specific checks."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from collections.abc import Callable

from bootstrap import policy_sources as sources, regulatory_updates as rules
from bootstrap import monitor_settings
from bootstrap import distribution_rules
from bootstrap.review_actions import next_steps
from bootstrap.policy_remediation import prepare_drafts
from bootstrap.jurisdiction_rules import COVERED, DEFAULT_FACTS, STATE_NAMES, guidance, required_checks, validate
from bootstrap.policy_monitor import PolicyMonitor, StaleReview, compare_documents
from bootstrap.policy_monitor import policy_location, read_policy_document
from bootstrap.repo_recon import iter_scan_files, scan_target_project


def _hash(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _known_provider(provider: str) -> bool:
    # The standalone governance CLI has no platform catalog. Only destination
    # reviews need the host's list of supported providers.
    from bootstrap.creator_connections import ROUTES

    return provider in ROUTES


def _scope(root: Path) -> dict | None:
    from apps.autopilot.workspace_scope import load_saved_autopilot_settings

    settings = load_saved_autopilot_settings(root)
    if not settings["configured"] or settings["watch_scope"] != "all_files" and not settings["selected_folders"]:
        return None
    folders = settings["selected_folders"] if settings["watch_scope"] == "workspace_only" else []
    return dict(mode=settings["watch_scope"], selected_folders=folders)


def _stored(root: Path) -> dict | None:
    # An unconfigured workspace should not acquire a metadata folder just by viewing Studio.
    folder = root / ".nomos42_data" / "policy-review"
    try:
        folder.lstat()
    except FileNotFoundError:
        return None
    state = PolicyMonitor(root).read()
    if state:
        state["states"], state["facts"] = validate(state["states"], state["facts"], stored=True)
    return state


def _matches(state: dict, scope: dict | None) -> bool:
    return scope is not None and state["scope"] == _hash(scope)


def _documents(state: dict | None, scope: dict | None) -> dict:
    states, facts = validate(state["states"], state["facts"]) if state else ([], DEFAULT_FACTS.copy())
    out = dict(configured=scope is not None, enabled=state is not None, states=states, facts=facts,
               state_names=STATE_NAMES, unsupported=sorted(set(states) - COVERED), checked_at=None,
               revision=state["revision"] if state else None, review_id=None, documents=[], guidance=[])
    if scope is None:
        return dict(out, status="NO_FOLDERS")
    if not state:
        return dict(out, status="NOT_CONFIGURED")
    if not _matches(state, scope) or not state["checked_at"]:
        return dict(out, status="NOT_CHECKED")
    out["checked_at"] = state["checked_at"]
    if state["incomplete"]:
        return dict(out, status="INCOMPLETE")
    docs = []
    for path, digest in sorted(state["latest"].items()):
        kind, provider = policy_location(path)
        docs.append(dict(path=path, sha256=digest, kind=kind, provider=provider,
                         topics=state.get("topics", {}).get(path, [])))
    out["documents"] = compare_documents(state["baseline"], docs)
    out["guidance"] = guidance(states, facts, docs) + distribution_rules.guidance(facts)
    changes = [item for item in out["documents"] if item["event"] != "unchanged"]
    if changes:
        for item in changes:
            if item["provider"]:
                detail = "Compare the authorized local copy with the provider's current terms before using this destination."
                if not _known_provider(item["provider"]):
                    detail = ("Unknown provider ID. Check the folder name. Until reviewed, this change "
                              "applies to all destinations. " + detail)
                if "attribution" in item["topics"]:
                    detail += " Check the exact credit wording in Destinations and credits."
                if "commercial_use" in item["topics"] or "distribution" in item["topics"]:
                    detail += " Confirm permitted uses for the planned distribution."
            else:
                detail = "Check the version that visitors will see against the project’s current data practices."
            out["guidance"].append(dict(title=item["path"], detail=detail))
    return dict(out, status="REVIEW" if changes else "OBSERVED")


def _view(state, scope):
    out = _documents(state, scope)
    out.update(sources=[], updates=[], drafts=[], regions=rules.selected_regions(out["states"]))
    if out["status"] not in {"REVIEW", "OBSERVED"}:
        return out
    rows = state.get("sources", [])
    out["sources"] = sources.summarize(rows, scope)
    out["updates"] = rules.changes(state)
    missing = sum(sources.status(row) == "unavailable" for row in rows)
    if missing:
        out["guidance"].append(dict(title="Linked source unavailable",
            detail="Refresh the connector or restore the local copy and folder access. Affected releases remain on hold."))
    if (out["status"] == "REVIEW" or out["updates"] or
            any(item["status"] in {"new", "changed"} for item in out["sources"])):
        out["status"] = "REVIEW"
        out["review_id"] = _hash([state["revision"], state["scope"], state["latest"], rows,
                                  rules.versions(state["states"]), missing])
    elif missing:
        out["status"] = "SOURCE_UNAVAILABLE"
    out["drafts"] = prepare_drafts(out)
    return out


def watch_signature(root, scope):
    state = _stored(root)
    if not state or not _matches(state, scope):
        return ""
    signature = sources.watch_signature(root, scope, state)
    site = monitor_settings.load(root)["site"]
    return _hash([signature, site, monitor_settings.site_status(root, site, state["latest"])]) if site else signature


def snapshot(root: Path) -> dict:
    return _view(_stored(root), _scope(root))


def website_documents(root: Path) -> dict | None:
    state = _stored(root)
    scope = _scope(root)
    if (state and _matches(state, scope) and scope["mode"] == "all_files"
            and not state["incomplete"] and state["checked_at"]):
        return state["latest"]
    return None


def agent_summary(root: Path) -> dict:
    """Expose saved counts and fixed next steps without fetching, acknowledging or releasing."""
    summary = _cached_summary(root)
    try:
        from bootstrap.platform_coverage import agent_capabilities
        summary["creator"] = agent_capabilities(root)
    except (ImportError, OSError, TypeError, ValueError, RecursionError):
        summary["creator"] = dict(standard="unavailable", publication_authorized=False)
    try:
        from bootstrap.runtime_status import installation
        component, version = installation()
        summary["runtime"] = dict(status=component, version=version)
    except (ImportError, OSError, ValueError, TypeError):
        summary["runtime"] = dict(status="unknown", version=None)
    if (root / ".nomos42_data" / "attribution").exists():
        try:
            from apps.autopilot.credit_monitor import summary as credit_counts
            summary["media_credits"] = credit_counts(root)
        except (OSError, ValueError, TypeError, RecursionError, ImportError):
            summary["media_credits"] = {"unavailable": True}
    summary["actions"] = next_steps(summary, summary.get("monitoring", {}))
    return summary


def _cached_summary(root):
    try:
        state = _stored(root)
        monitoring = monitor_settings.agent_status(root, state["latest"] if state and not state["incomplete"]
                                                   and _matches(state, _scope(root)) else None)
        if state is None:
            return {"status": "NOT_CONFIGURED", "monitoring": monitoring, "release_check_required": True}
        view = _view(state, _scope(root))
        return dict(status=view["status"], checked_at=view["checked_at"], cached=True,
                    changed_documents=sum(item["event"] != "unchanged" for item in view["documents"]),
                    changed_sources=sum(item["status"] in {"new", "changed"} for item in view["sources"]),
                    unavailable_sources=sum(sources.status(item) == "unavailable" for item in state.get("sources", [])),
                    guidance_changes=len(view["updates"]), unsupported_regions=len(view["unsupported"]),
                    draft_count=len(view["drafts"]),
                    release_check_required=True, monitoring=monitoring)
    except (OSError, ValueError, TypeError, RecursionError):
        return {"status": "UNAVAILABLE", "release_check_required": True}


def receive_connector_copy(root: Path, delivery: sources.ConnectorCopy, body: bytes | None) -> dict:
    """Trusted host entry point. The host must retry concurrent updates with fresh state."""
    prior = _stored(root)
    scope = _scope(root)
    if not prior or not _matches(prior, scope):
        raise PermissionError("Configure policy review and confirm folders first")
    regions = {item["id"] for item in rules.selected_regions(prior["states"])}
    rows = sources.receive(prior.get("sources", []), regions, root, delivery, body)
    return _save(root, scope, dict(prior, sources=rows), prior)


def _observed(root, prior: dict | None, scope: dict, recon: dict, states: list[str], facts: dict) -> dict:
    old = prior if prior and _matches(prior, scope) else {}
    incomplete = bool(recon["unreadable_count"])
    latest = {doc["path"]: doc["sha256"] for doc in recon["policy_documents"]}
    topics = {doc["path"]: doc["topics"] for doc in recon["policy_documents"]}
    return dict(scope=_hash(scope), states=states, facts=facts, baseline=old.get("baseline", {}),
                sources=sources.observe(root, scope, (prior or {}).get("sources", [])),
                rules=rules.baseline(prior, states),
                latest=old.get("latest", {}) if incomplete else latest,
                topics=old.get("topics", {}) if incomplete else topics,
                checked_at=datetime.now(timezone.utc).isoformat(), incomplete=incomplete)


def _save(root: Path, scope: dict, state: dict, previous: dict | None) -> dict:
    if _scope(root) != scope:
        raise StaleReview("Folder selection changed")
    saved = PolicyMonitor(root).write(state, previous["revision"] if previous else None)
    return _view(saved, _scope(root))


def update(root: Path, payload: dict) -> dict:
    """Rescan at acknowledgment. Never accept a document list or decision supplied by the browser."""
    prior = _stored(root)
    scope = _scope(root)
    if not scope:
        raise PermissionError("Select project folders in Setup")
    action = payload.get("action")
    if action == "save" and set(payload) == {"action", "revision", "facts", "states"}:
        states, facts = validate(payload["states"], payload["facts"])
    elif prior and ((action == "link" and "revision" in payload) or (action == "scan" and set(payload) == {"action", "revision"}) or
                    (action == "acknowledge" and set(payload) == {"action", "review_id"})):
        states, facts = validate(prior["states"], prior["facts"])
    else:
        raise ValueError("Unexpected request")
    if action == "acknowledge":
        if not payload["review_id"] or _view(prior, scope)["review_id"] != payload["review_id"]:
            raise StaleReview("Review changed")
    elif payload["revision"] != (prior["revision"] if prior else None):
        raise StaleReview("Settings changed")
    if action == "link":
        if not _matches(prior, scope):
            raise StaleReview("Check the current folder selection")
        prior = dict(prior, sources=sources.link(root, scope, prior, payload))
    folders = scope["selected_folders"] if scope["mode"] == "workspace_only" else None
    recon = scan_target_project(root, selected_folders=folders)
    observed = _observed(root, prior, scope, recon, states, facts)
    if action == "acknowledge":
        if (observed["incomplete"] or observed["latest"] != prior["latest"]
                or observed["sources"] != prior.get("sources", [])):
            _save(root, scope, observed, prior)
            raise StaleReview("Check the latest versions")
        observed["baseline"] = observed["latest"].copy()
        for item in observed["sources"]:
            if sources.status(item) != "unavailable":
                item["baseline"] = item["sha256"]
        observed["rules"] = rules.versions(states)
        if payload["review_id"] != _view(prior, scope)["review_id"]:
            raise StaleReview("Review changed")
    return _save(root, scope, observed, prior)


def policy_inventory(recon: dict, previous: dict) -> dict:
    """Compare adjacent complete observations inside the same folder selection."""
    prior = previous.get("policy_inventory", {})
    baseline = prior.get("last_complete") if isinstance(prior, dict) else None
    if not isinstance(baseline, dict):
        baseline = None
    if recon.get("unreadable_count"):
        return {"status": "INCOMPLETE", "last_complete": baseline, "changes": [],
                "unreadable": list(recon.get("policy_unreadable", []))}
    current = {item["path"]: item["sha256"] for item in recon.get("policy_documents", [])}
    changes = []
    if baseline is not None:
        for path in sorted(set(current) | set(baseline)):
            if baseline.get(path) == current.get(path):
                continue
            kind = "added" if path not in baseline else "removed" if path not in current else "updated"
            changes.append({"path": path, "event": kind})
    return {"status": "INITIAL" if baseline is None else "CHANGED" if changes else "UNCHANGED",
            "last_complete": current, "changes": changes, "unreadable": []}


def observe_cycle(root: Path, scope: dict, recon: dict) -> None:
    """Reuse the worker scan without changing any creator acknowledgment."""
    previous = _stored(root)
    if previous is None or not _matches(previous, scope):
        return
    states, facts = validate(previous["states"], previous["facts"])
    observed = _observed(root, previous, scope, recon, states, facts)
    if any(previous.get(k) != v for k, v in observed.items() if k != "checked_at"):
        _save(root, scope, observed, previous)


def _applies(provider: str, destination: str) -> bool:
    # Only a known, distinct destination can be separated from this release.
    return (not destination or not provider or provider == destination
            or not _known_provider(destination) or not _known_provider(provider))


def _relevant(digests: dict, destination: str) -> dict:
    return {path: value for path, value in digests.items() if _applies(policy_location(path)[1], destination)}


def review_reason(root: Path, recon: dict, destination: str = "") -> str:
    state = _stored(root)
    if state is None:
        return monitor_settings.website_check(root, destination, {})[0]
    scope = _scope(root)
    if not _matches(state, scope) or state["incomplete"] or not state["checked_at"]:
        return "CHECK_POLICY_SCOPE"
    live = {item["path"]: item["sha256"] for item in recon["policy_documents"]}
    if _relevant(state["baseline"], destination) != _relevant(live, destination):
        return "CHECK_POLICY_VERSION"
    from bootstrap.jurisdiction_coverage import validate_for_release
    try:
        validate_for_release(state, destination)
    except StaleReview:
        return "CHECK_GUIDANCE_VERSION"
    return sources.reason(root, scope, state, destination) or monitor_settings.website_check(root, destination, live)[0]


def current_policy_digests(root: Path, applies: Callable[[str], bool]) -> dict[str, str]:
    """Recheck the applicable file set at handoff without reading unrelated project files."""
    def unavailable(error):
        raise error

    digests = {}
    for path, info in iter_scan_files(root, [root], restricted=True, on_error=unavailable, policies_only=True):
        rel = path.relative_to(root).as_posix()
        if not rel.startswith("governance/") and applies(policy_location(rel)[1]):
            raw, _ = read_policy_document(path, root, info)
            digests[rel] = hashlib.sha256(raw).hexdigest()
    return digests


def release_context(root: Path, destination: str, route: str, *, handoff: bool = False,
                    account: str | None = None) -> tuple[str, tuple[str, ...]]:
    """Bind reviewed versions and applicable host checks to the connected release."""
    state = _stored(root)
    if state is None:
        if monitor_settings.website_check(root, destination, {}, account)[0]:
            raise StaleReview("Website review required")
        return "", ()
    scope = _scope(root)
    if not _matches(state, scope) or state["incomplete"] or not state["checked_at"]:
        raise PermissionError("Check project documents first")
    from bootstrap.jurisdiction_coverage import validate_for_release
    validate_for_release(state, destination)
    checks = required_checks(state["states"], state["facts"], route)
    relevant_facts, platform_checks = distribution_rules.release_requirements(state["facts"], destination, route)
    baseline = _relevant(state["baseline"], destination)
    if handoff:
        if scope["mode"] != "all_files":
            raise PermissionError("Check project folders first")
        current = current_policy_digests(root, lambda provider: _applies(provider, destination))
        if (current != baseline or sources.reason(root, scope, state, destination)
                or scope != _scope(root) or state != _stored(root)):
            raise StaleReview("Project documents or settings changed")
    issue, binding = monitor_settings.website_check(root, destination, baseline, account)
    if issue:
        raise StaleReview(issue)
    evidence = [[r["kind"], r["target"], r["path"], r["baseline"]]
                for r in sources.relevant(state.get("sources", []), destination)]
    if binding:
        evidence.append(binding)
    return _hash([state["scope"], state["states"], relevant_facts, baseline, evidence,
                  rules.relevant(state, destination), platform_checks]), checks + platform_checks
