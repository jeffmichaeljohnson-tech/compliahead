"""Private, revision-checked state for opted-in public and creator API checks."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
import time
import uuid

from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors, write_regular_file_atomic
from bootstrap.fs_file_lock import exclusive_file_lock, workspace_rlock
from bootstrap.policy_monitor import StaleReview
from bootstrap.website_monitor import canonical_site
from bootstrap.website_products import matches, valid_products


def initial():
    return dict(revision=None, site=None, setup=None,
                federal=dict(enabled=False, status="off", checked_at=None, rules=[], new=[], gap=False))


def _hex(value, n=32):
    return type(value) is str and re.fullmatch("[a-f0-9]{" + str(n) + "}", value)


def _stamp(record):
    stamp = record["checked_at"]
    if record["status"] in ("off", "pending"):
        return stamp is None
    return type(stamp) is int and 0 < stamp < 2**40


def validate(data):
    if type(data) is not dict or data.keys() != initial().keys() or not _hex(data["revision"]):
        raise ValueError("Invalid monitor settings")
    if data["setup"] is not None:
        from bootstrap.website_setup import validate_receipt
        validate_receipt(data["setup"])
    fed, site = data["federal"], data["site"]
    if (type(fed) is not dict or fed.keys() != initial()["federal"].keys()
            or type(fed["enabled"]) is not bool or type(fed["gap"]) is not bool or not _stamp(fed)
            or fed["status"] not in ("off", "pending", "current", "changed", "unavailable")
            or fed["enabled"] != (fed["status"] != "off")
            or type(fed["rules"]) is not list or type(fed["new"]) is not list):
        raise ValueError("Invalid public feed state")
    if fed["status"] in ("off", "pending") and (fed["rules"] or fed["gap"]):
        raise ValueError("Unexpected public feed data")
    if fed["rules"]:
        from bootstrap.federal_register import validate_rules
        validate_rules(fed["rules"])
    elif fed["status"] in ("changed", "current"):
        raise ValueError("Missing rule index")
    numbers = {item["number"] for item in fed["rules"]}
    if (any(type(item) is not str or item not in numbers for item in fed["new"])
            or len(set(fed["new"])) != len(fed["new"])):
        raise ValueError("Invalid index changes")
    if site is None:
        return
    keys = {"site_id", "origin", "selection", "status", "checked_at", "terms_sha256", "privacy_sha256", "verified"}
    if (type(site) is not dict or site.keys() not in (keys, keys | {"products"})
            or not _hex(site["site_id"]) or not _hex(site["selection"]) or not _stamp(site)
            or site["status"] not in ("off", "pending", "current", "changed", "unavailable")
            or type(site["verified"]) is not bool):
        raise ValueError("Invalid website state")
    canonical_site(site["origin"])
    multi = "products" in site
    if multi and (not site["verified"] or not valid_products(site["products"])):
        raise ValueError("Invalid product evidence")
    for key in ("terms_sha256", "privacy_sha256"):
        if (site["verified"] and not multi and not _hex(site[key], 64)
                or (multi or not site["verified"]) and site[key] is not None):
            raise ValueError("Invalid website evidence")
    if site["status"] in ("current", "changed") and not site["verified"]:
        raise ValueError("Unverified website")
    if site["status"] in ("off", "pending") and site["verified"]:
        raise ValueError("Unexpected website evidence")


def _unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("Duplicate setting")
    return dict(pairs)


def _location(root):
    return Path(root) / ".nomos42_data" / "live-monitor" / "settings.json"


def load(root):
    path = _location(root)
    verify_no_symlink_ancestors(path)
    try:
        info = path.parent.lstat()
    except FileNotFoundError:
        return initial()
    if not stat.S_ISDIR(info.st_mode) or os.name == "posix" and (
            info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise PermissionError("Private directory required")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        raise ValueError("Missing monitor settings") from None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077)):
            raise PermissionError("Private file required")
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError("Settings too large")
    try:
        result = json.loads(raw.decode(), object_pairs_hook=_unique)
    except RecursionError:
        raise ValueError("Invalid settings") from None
    if type(result) is dict and result.keys() == {"revision", "site", "federal"}:
        result["setup"] = None
    validate(result)
    return result


def save(root, data):
    path = _location(root)
    previous = data["revision"]
    updated = dict(data, revision=uuid.uuid4().hex)
    validate(updated)
    raw = json.dumps(updated, sort_keys=True, separators=(",", ":"))
    if len(raw) > 65536:
        raise ValueError("Settings too large")
    with workspace_rlock(root, "live-monitor"):
        verify_no_symlink_ancestors(path)
        parent = path.parent.parent
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        lock = parent / ".live-monitor.lock"
        verify_no_symlink_ancestors(lock)
        with exclusive_file_lock(lock) as fd:
            if os.fstat(fd).st_nlink != 1:
                raise PermissionError("Invalid monitor lock")
            if load(root)["revision"] != previous:
                raise StaleReview("Monitoring changed")
            if previous is None:
                path.parent.mkdir(mode=0o700)
            write_regular_file_atomic(path, raw, root_boundary=root)
            if load(root) != updated:
                raise OSError("Could not verify saved settings")
    return updated


def displayed_status(record):
    if record["status"] in ("current", "changed") and not 0 <= time.time()-record["checked_at"] < 48*3600:
        return "expired"
    return record["status"]


def site_selected(root, site):
    from bootstrap.creator_connections import CreatorConnections
    return CreatorConnections(root).selections().get(("website", site["origin"])) == site["selection"]


def website_check(root, destination, digests, account=None):
    if destination and destination != "website":
        return "", None
    site = load(root)["site"]
    if site is None:
        return "", None
    if not site_selected(root, site):
        from bootstrap.creator_connections import CreatorConnections
        if site["status"] == "off" and ("website", site["origin"]) not in CreatorConnections(root).selections():
            return "", None
        return "CHECK_WEBSITE_SELECTION", None
    if account is not None and account != site["origin"]:
        return "CHECK_WEBSITE_SELECTION", None
    if displayed_status(site) not in ("current", "changed"):
        return "CHECK_WEBSITE_UNAVAILABLE", None
    if not matches(site, digests):
        return "CHECK_WEBSITE_VERSION", None
    return "", [site["site_id"], site["selection"]]


def site_status(root, site, documents):
    if not site or site["status"] == "off":
        return "off"
    if documents is None or not site_selected(root, site):
        return "unavailable"
    status = displayed_status(site)
    if status == "current" and not matches(site, documents):
        return "changed"
    return status


def agent_status(root, documents=None):
    """No addresses, IDs, or externally supplied text leave the local review."""
    state = load(root)
    site = state["site"]
    paused, detached = False, False
    if site:
        from bootstrap.creator_connections import CreatorConnections
        saved = CreatorConnections(root).selections().get(("website", site["origin"]))
        paused = site["status"] == "off" and bool(saved)
        detached = site["status"] != "off" and saved != site["selection"]
    return dict(website=site_status(root, site, documents), federal=displayed_status(state["federal"]),
                new_rules=len(state["federal"]["new"]), index_gap=state["federal"]["gap"],
                paused=paused, detached=detached)
