"""Local scheduling for explicitly selected APIs. Viewing status performs no network I/O."""
from __future__ import annotations

from http.client import HTTPException
import json
import os
import re
import shutil
import subprocess
import time
import uuid

from bootstrap import federal_register, monitor_settings as settings, policy_review, website_monitor
from bootstrap.creator_connections import CreatorConnections
from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors
from bootstrap.fs_file_lock import exclusive_file_lock, FileLockTimeout
from bootstrap.policy_monitor import StaleReview
from bootstrap import website_products, website_setup
from bootstrap.review_actions import next_steps


def _sites(root):
    sites = {}
    for (provider, origin), selection in CreatorConnections(root).selections().items():
        if provider == "website":
            try:
                website_monitor.canonical_site(origin)
            except ValueError:
                continue
            sites[origin] = selection
    return sites


def snapshot(root, youtube=None):
    state = settings.load(root)
    sites = _sites(root)
    documents = policy_review.website_documents(root)
    site = state["site"]
    view = None
    if site and site["status"] != "off":
        status = settings.site_status(root, site, documents)
        view = dict(origin=site["origin"], site_id=site["site_id"], status=status,
                    checked_at=site["checked_at"], template=website_monitor.local_hashes(documents or {}))
    fed = state["federal"]
    channel = youtube.monitor_status() if youtube else dict(status="unconfigured", count=0,
                                                           checked_at=None, expires=None)
    paused = site["origin"] if site and site["status"] == "off" and site["origin"] in sites else None
    evidence = None
    if view and site["verified"] and view["status"] in ("changed", "current"):
        evidence = site
    products = website_products.describe(documents or {}, evidence)
    setup = website_setup.preview(root, state, documents)
    review = policy_review.agent_summary(root)
    actions = next_steps(review, review.get("monitoring", {}), setup=setup, youtube=channel["status"])
    return dict(revision=state["revision"], configured=documents is not None, paused=paused,
                setup=setup, actions=actions, products=products,
                websites=[paused] if paused else sorted(sites),
                site=view, federal=dict(fed, status=settings.displayed_status(fed)), youtube=channel)


def _due(record, manual):
    return due_at(record, manual, time.time())


def due_at(record, manual, now):
    if not record or record["status"] == "off":
        return False
    if not manual and record.get("verified") is False:
        return False
    last = record["checked_at"]
    interval = 30 if manual else 900 if record["status"] == "unavailable" else 86400
    return last is None or now - last >= interval


def _refresh_rules(fed):
    rows = federal_register.fetch_ftc_rules()
    federal_register.validate_rules(rows)
    old = {row["number"] for row in fed["rules"]}
    numbers = [row["number"] for row in rows]
    unseen = [n for n in numbers if (old and n not in old) or n in fed["new"]]
    gap = fed["gap"] or bool(set(fed["new"]).difference(numbers)) or bool(old and old.isdisjoint(numbers))
    return dict(fed, rules=rows, new=unseen, gap=gap, status="changed" if unseen or gap else "current")


def _refresh_site(root, site):
    if not settings.site_selected(root, site) or policy_review.website_documents(root) is None:
        raise PermissionError("Website selection changed")
    hashes = website_monitor.fetch_manifest(site["origin"], site["site_id"])
    if not settings.site_selected(root, site) or policy_review.website_documents(root) is None:
        raise PermissionError("Website selection changed")
    documents = policy_review.current_policy_digests(root, lambda provider: not provider)
    updated = dict(site, verified=True, terms_sha256=None, privacy_sha256=None,
                   status="current" if website_monitor.matches(hashes, documents) else "changed")
    updated.pop("products", None)
    updated.update(hashes)
    return updated, type(hashes) is website_monitor.ManifestResponse


def check(root, state, source, *, manual):
    return check_observed(root, state, source, manual=manual)[0]


def check_observed(root, state, source, *, manual):
    """Keep transport provenance scoped to this request, never infer it from saved state."""
    record = state[source]
    if not _due(record, manual):
        if manual:
            raise ValueError("Check unavailable or too recent")
        return None, False
    # One fetch per source across Studio and the local worker. Stop never
    # waits on this lock. A concurrent change invalidates the result on save.
    lock = root / ".nomos42_data" / (".live-" + source + ".lock")
    verify_no_symlink_ancestors(lock)
    with exclusive_file_lock(lock, timeout_sec=0.1) as fd:
        if os.fstat(fd).st_nlink != 1 or settings.load(root)["revision"] != state["revision"]:
            raise StaleReview("Reload monitoring status")
        observed = False
        try:
            if source == "federal":
                updated = _refresh_rules(record)
            elif source == "site":
                updated, observed = _refresh_site(root, record)
            else:
                raise ValueError("Unknown monitor")
        except (OSError, HTTPException, ValueError, RecursionError):
            updated = dict(record, status="unavailable")
        state[source] = dict(updated, checked_at=int(time.time()))
        return settings.save(root, state), observed


def poll_github_readonly_prs(root, repo_slug: str = "", *, opt_in: bool = False, limit: int = 10) -> dict:
    """Opt-in read-only local `gh` CLI open PR poll. Never runs unless `opt_in=True`."""
    if not opt_in:
        return {"status": "disabled", "network_used": False, "read_only": True, "prs": []}
    slug = str(repo_slug or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}", slug):
        raise ValueError("INVALID_GITHUB_REPO_SLUG")
    _owner, repo_name = slug.split("/", 1)
    if repo_name in (".", "..") or repo_name.startswith("-"):
        raise ValueError("INVALID_GITHUB_REPO_SLUG")
    gh_bin = shutil.which("gh")
    if not gh_bin:
        return {"status": "gh_cli_missing", "repo": slug, "network_used": False, "read_only": True, "prs": []}
    bounded_limit = max(1, min(int(limit), 25))
    cmd = [gh_bin, "pr", "list", "--repo", slug, "--state", "open", "--limit", str(bounded_limit),
           "--json", "number,title,headRefName,updatedAt,url"]
    try:
        proc = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True, timeout=15, shell=False, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"status": "unavailable", "repo": slug, "network_used": True, "read_only": True, "error": type(exc).__name__, "prs": []}
    if proc.returncode != 0:
        return {"status": "unavailable", "repo": slug, "network_used": True, "read_only": True, "error": f"gh_exit_{proc.returncode}", "prs": []}
    raw_out = proc.stdout or ""
    if len(raw_out) > 524_288:
        return {"status": "unavailable", "repo": slug, "network_used": True, "read_only": True, "error": "stdout_too_large", "prs": []}
    try:
        rows = json.loads(raw_out or "[]")
        if not isinstance(rows, list):
            raise ValueError("PR_LIST_NOT_ARRAY")
    except ValueError:
        return {"status": "unavailable", "repo": slug, "network_used": True, "read_only": True, "error": "invalid_json", "prs": []}
    prs = [r for r in rows[:bounded_limit] if isinstance(r, dict)]
    return {"status": "ok", "repo": slug, "network_used": True, "read_only": True, "count": len(prs), "prs": prs}


def tick(root):
    from apps.autopilot.credit_monitor import refresh
    from apps.autopilot.media_progress import advance
    refresh(root)
    advance(root)
    for source in ("site", "federal"):
        try:
            check(root, settings.load(root), source, manual=False)
        except (StaleReview, FileLockTimeout):
            continue


def _local_owner(root):
    from apps.autopilot.background_status import observed
    from apps.autopilot.binder_organizer import background_worker_status
    return observed(root) not in ("running", "starting", "waiting") and not background_worker_status(root)["worker_running"]


def studio_loop(studio, stopped):
    from apps.autopilot.media_progress import advance
    try:
        root = studio.workspace_root
        if not stopped.is_set() and _local_owner(root):
            advance(root)
    except (OSError, ValueError, TypeError, RecursionError):
        pass
    while not stopped.wait(30):
        try:
            studio.connections.background.refresh()
        except (OSError, ValueError, TypeError, RecursionError):
            # A changed or unreadable selection stops the session.
            studio.connections.background.stop(forget=False)
        if stopped.is_set():
            return
        try:
            root = studio.workspace_root
            if _local_owner(root):
                tick(root)
        except (OSError, ValueError, TypeError, RecursionError):
            # Invalid settings also prevent website release and are reported by the status route.
            pass
        if not stopped.is_set():
            try:
                from apps.autopilot import processing_worker
                processing_worker.tick(studio.workspace_root, getattr(studio, "processing_host", None))
            except (OSError, ValueError, TypeError, RecursionError):
                # Skip this optional summary. Independent source checks continue.
                pass
        if studio.youtube is not None and not stopped.is_set():
            studio.youtube.refresh_monitor()


def update(root, payload, youtube=None):
    state = settings.load(root)
    action = payload.get("action")
    fields = {"action", "revision"}
    if action in ("site_enable", "federal_enable", "youtube_start"):
        fields.add("authorized")
        if payload.get("authorized") is not True:
            raise PermissionError("Authorization required")
    if action == "site_enable":
        fields.add("origin")
    if action == "youtube_start":
        fields.update(("privacy_accepted", "notice_revision"))
        if not fields.issubset(payload):
            raise PermissionError("Review the current privacy notice before signing in.")
    setup_action = action in ("site_prepare", "site_undo", "site_download")
    if setup_action:
        fields.add("setup_revision")
    if set(payload) != fields or type(action) is not str:
        raise ValueError("Unexpected request")
    if payload["revision"] != state["revision"]:
        raise StaleReview("Monitoring changed")
    site, fed = state["site"], state["federal"]
    if setup_action:
        result = website_setup.apply(root, state, action, payload["setup_revision"])
        if result is not None:
            return result
    elif action.startswith("youtube_"):
        if not youtube:
            raise PermissionError("Configure Studio sign-in first")
        if action == "youtube_start":
            return dict(url=youtube.begin(monitor=True, privacy_accepted=payload["privacy_accepted"],
                                          notice_revision=payload["notice_revision"]))
        if action == "youtube_check":
            youtube.refresh_monitor(force=True)
        elif action == "youtube_stop":
            youtube.clear()
        else:
            raise ValueError("Invalid channel action")
    elif action in ("site_check", "federal_check"):
        check(root, state, action.split("_")[0], manual=True)
    else:
        if action == "site_enable" and (not site or site["status"] == "off"):
            origin = payload["origin"]
            website_monitor.canonical_site(origin)
            sites = _sites(root)
            if (origin not in sites or policy_review.website_documents(root) is None
                    or site and site["origin"] in sites and origin != site["origin"]):
                raise PermissionError("Check the saved selection")
            state["site"] = dict(origin=origin, selection=sites[origin], site_id=uuid.uuid4().hex,
                                 verified=False, terms_sha256=None, privacy_sha256=None,
                                 status="pending", checked_at=None)
        elif action == "site_stop" and site:
            site.pop("products", None)
            site.update(status="off", verified=False, terms_sha256=None, privacy_sha256=None, checked_at=None)
        elif action == "federal_enable" and not fed["enabled"]:
            fed.update(enabled=True, status="pending")
        elif action == "federal_seen" and fed["enabled"] and (fed["new"] or fed["gap"]):
            if fed["status"] == "changed":
                fed["status"] = "current"
            fed.update(new=[], gap=False)
        elif action == "federal_stop" and fed["enabled"]:
            state["federal"] = settings.initial()["federal"]
        else:
            raise ValueError("Invalid monitor action")
        settings.save(root, state)
    return snapshot(root, youtube)
