"""Private fingerprints for reversible local corrections and fresh Studio previews."""
from datetime import datetime, timezone
import re
import time

from apps.autopilot import correction_history as store, media_cache, media_discovery as media
from bootstrap import correction_drafts as drafts, correction_preferences as preferences
from bootstrap.creator_connections import CreatorConnections
from bootstrap.media_replacements import proposals
from bootstrap.permission_reuse import effective_index


def _token(value):
    return type(value) is str and re.fullmatch("[a-f0-9]{64}", value)


def validate(history):
    if type(history) is not dict or len(history) > 512:
        raise ValueError("Invalid correction history")
    count = 0
    for key, entries in history.items():
        if not _token(key) or type(entries) is not dict:
            raise ValueError("Invalid correction group")
        count += len(entries)
        if count > drafts.LIMIT:
            raise ValueError("Correction limit")
        for file_id, plan in entries.items():
            if (not _token(file_id) or type(plan) is not list or len(plan) != 3
                    or plan[0] != "" and not _token(plan[0])
                    or plan[1] not in ("original","review","credit","substitute")
                    or (not _token(plan[2]) if plan[1] in ("credit","substitute") else plan[2] != "")):
                raise ValueError("Invalid correction")


def update(root, scan, index, prior, result, stamp, eligible):
    previous = prior.get("history", {}) if prior and prior["scope"] == result["scope"] else {}
    if result["state"] != "checked":
        result["history"] = previous
        return
    selections = CreatorConnections(root).selections()
    try:
        history, held = drafts.prepare(scan["items"], index, selections, previous, result["scope"],
                                       now=datetime.fromtimestamp(stamp, timezone.utc), eligible=eligible)
    except ValueError:
        result.update(state="incomplete", prepared=0, review=0, history=previous)
        return
    validate(history)
    result["history"] = {key:dict(sorted(entries.items())) for key, entries in sorted(history.items())}
    disputed = {drafts.asset_id(item) for item in scan["items"] if item["document_review"]}
    result["review"] = len(held | disputed)


def summary(data, choices, source):
    if data["state"] != "checked":
        return {}
    total = sum(bool(row[2]) for group in data.get("history", {}).values() for row in group.values())
    result = {"corrections":total} if total else {}
    if total and choices["choices"]:
        paused = sum(preferences.paused_count(plans, choices, preferences.owner(data["scope"], use, source))
                     for use, plans in data["history"].items())
        if paused:
            result["set_aside"] = paused
    return result


def preview(connections, key, selection, rows, accounts=(), selections=None, *, change=None, studio=None):
    """Reconstruct decisions under the same lock as worker retirement and receipt writes."""
    from contextlib import nullcontext
    from apps.autopilot.media_progress import _read
    from apps.autopilot.credit_monitor import _inputs
    root = connections.root
    with media._workspace(root) as ws, media._directory(ws, media_cache._FOLDER) as folder:
        with (store.locked(folder) if change else nullcontext()):
            grant = media._grant(ws)
            scope = media_cache._prefix(ws, grant).hex()
            try:
                saved = _read(folder)
            except (ValueError, TypeError, RecursionError, OverflowError):
                saved = None
            now = time.time()
            if (not grant[0] or not saved or saved["state"] != "checked" or saved["scope"] != scope
                    or saved["inputs"] != _inputs(root)[3].hex() or not 0 <= now - saved["checked"] < 125
                    or saved["expiry"] and now >= saved["expiry"]):
                if change:
                    raise ValueError("Wait for the next complete scan")
                return []
            use = drafts.destination_id(key, selection)
            group = saved.get("history", {}).get(use, {})
            actor = preferences.owner(scope, use, connections.source)
            data = store.read(folder)
            drafts.attach(rows, group, scope)
            preferences.personalize(rows, data, actor)
            if change:
                if (studio.connections is not connections or studio.workspace_root != root
                        or connections.selections().get(key) != selection):
                    raise ValueError("Project or selection changed")
                preferences.change(data, actor, use, rows, change, group, int(now))
                store.save(root, ws, grant, folder, data)
            for account in accounts:
                pair = account["provider"], account["account"]
                target = drafts.destination_id(pair, selections[pair])
                plans = saved.get("history", {}).get(target, {})
                count = sum(bool(plan[2]) for plan in plans.values())
                if count:
                    account["corrections"] = count
                    paused = preferences.paused_count(plans, data, preferences.owner(scope, target, connections.source))
                    if paused:
                        account["set_aside"] = paused
            if any(r.get("correction", {}).get("kind") == "substitute" for r in rows):
                for row in rows:
                    row["choice_format"] = preferences.eligible(row)
            media._check(root, ws, grant)
            return preferences.receipts(data, actor, rows)


def download(studio, connections, key, selection, revision, rows):
    from apps.autopilot.credit_monitor import project_media
    root = connections.root
    def locate(current):
        if (studio.workspace_root != root or studio.connections is not connections
                or connections.selections().get(key) != selection or not _token(revision)):
            raise ValueError("Project or selection changed")
        source, = [r for r in current if r.get("correction", {}).get("revision") == revision]
        chosen, = [r for r in current if r["path"] == source["correction"]["path"]]
        return source, chosen
    source, chosen = locate(rows)
    if source["correction"]["paused"]:
        raise ValueError("Restore this correction before export")
    body = drafts.archive(connections, key, selection, source, chosen)
    scan = project_media(root)
    if scan["status"] != "ready":
        raise ValueError("Recheck the current files")
    fresh = proposals(scan["items"], effective_index(connections), *key, selection)
    preview(connections, key, selection, fresh, change=dict(action="correction", revision=revision), studio=studio)
    return body
