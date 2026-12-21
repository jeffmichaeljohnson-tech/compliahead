"""Evaluate a minimized batch of saved check signals. No result can authorize release."""
from collections import OrderedDict
from copy import deepcopy
from pathlib import Path
import re
import secrets
import threading
import time

from bootstrap import processing_modes as modes

_LOCK = threading.Lock()
_RUNNING = set()
_RECENT = OrderedDict()
_INTERVAL = 300
_SIGNALS = {
    "policy": ("changed_documents", "changed_sources", "unavailable_sources",
               "guidance_changes", "unsupported_regions", "draft_count"),
    "media": ("pending", "review", "corrections"),
}


def recent(root, revision):
    with _LOCK:
        value = _RECENT.get((Path(root).absolute(), revision))
        if value and 0 <= time.time() - value["checked"] < _INTERVAL * 2:
            return deepcopy(value)
    return None


def _signals(area, state, source):
    row = dict(area=area, state=state)
    for name in _SIGNALS[area]:
        value = source.get(name, 0)
        if type(value) is not int or not 0 <= value <= 100000:
            raise ValueError("Check count unavailable")
        row[name] = value > 0
    return row


def _observe(root):
    from apps.autopilot.media_progress import snapshot
    from bootstrap.policy_review import agent_summary
    policy = agent_summary(root)
    media = snapshot(root)
    policy_status = {"REVIEW":"review", "OBSERVED":"observed"}.get(policy.get("status"), "unknown")
    media_status = "observed" if media.get("state") == "checked" and "review" in media else "unknown"
    return [_signals("policy", policy_status, policy), _signals("media", media_status, media)]


def _evaluate(row):
    area = row.get("area") if type(row) is dict else None
    if (area not in _SIGNALS or set(row) != {"area", "state", *_SIGNALS[area]}
            or row["state"] not in ("observed", "review", "unknown")
            or any(type(row[name]) is not bool for name in _SIGNALS[area])):
        raise ValueError("Unexpected review signal")
    unknown = row["state"] == "unknown"
    tasks = []
    if area == "policy":
        if row["unavailable_sources"] or unknown:
            tasks.append("check_sources")
            unknown = True
        if row["changed_documents"] or row["changed_sources"] or row["state"] == "review":
            tasks.append("review_notices")
        if row["guidance_changes"] or row["unsupported_regions"]:
            tasks.append("review_regions")
        if row["draft_count"]:
            tasks.append("check_drafts")
    else:
        if unknown or row["pending"]:
            tasks.append("check_inventory")
            unknown = True
        if row["review"]:
            tasks.append("review_media")
        if row["corrections"]:
            tasks.append("view_corrections")
    state = "incomplete" if unknown else "review" if tasks else "observed"
    return dict(area=area, state=state, tasks=tasks)


def evaluate_batch(request):
    """Pure worker contract, equally runnable on-device or by an authorized host."""
    if (type(request) is not dict or set(request) != {"batch", "request"}
            or type(request["request"]) is not str or not re.fullmatch("[0-9a-f]{32}", request["request"])
            or type(request["batch"]) is not list or not 1 <= len(request["batch"]) <= 2):
        raise ValueError("Invalid batch")
    results = [_evaluate(row) for row in request["batch"]]
    if len({row["area"] for row in results}) != len(results):
        raise ValueError("Duplicate review group")
    return dict(request=request["request"], results=results)


def _compute(root, host, config, grant, batch):
    if config["status"] != "ready":
        raise PermissionError("Processing authorization unavailable")
    if config["mode"] == "local":
        return [_evaluate(row) for row in batch]
    count = 1 if config["mode"] == "hybrid" else 2
    request = dict(batch=deepcopy(batch[:count]), request=secrets.token_hex(16))
    expected = evaluate_batch(request)
    # The host rechecks the local grant at send time. Only the request may leave.
    if modes.resolve(root, host) != (config, grant):
        raise ValueError("Processing selection changed")
    result = host.compute(grant, request)
    if (type(result) is not dict or set(result) != {"request", "results"}
            or type(result["request"]) is not str or type(result["results"]) is not list
            or len(result["results"]) != count or any(type(row) is not dict or
                set(row) != {"state","area","tasks"} or type(row["area"]) is not str
                or type(row["state"]) is not str or type(row["tasks"]) is not list
                or len(row["tasks"]) > 4 or any(type(code) is not str for code in row["tasks"])
                for row in result["results"]) or result != expected):
        raise ValueError("Review results unavailable")
    return deepcopy(result["results"]) + [_evaluate(row) for row in batch[count:]]


def run(root, host=None, *, expected=None):
    root = Path(root).absolute()
    config, grant = modes.resolve(root, host)
    revision = config["revision"]
    if expected is not None and expected != revision:
        raise ValueError("Refresh processing settings")
    with _LOCK:
        if root in _RUNNING:
            raise ValueError("Review is already running")
        _RUNNING.add(root)
    try:
        try:
            batch = _observe(root)
            rows = _compute(root, host, config, grant, batch)
            if _observe(root) != batch:
                raise ValueError("Review changed")
            tasks = [code for row in rows for code in row["tasks"]]
            status = "incomplete" if any(r["state"] == "incomplete" for r in rows) else "checked"
            result = dict(status=status, checked=int(time.time()), tasks=tasks)
        except Exception:
            result = dict(status="unavailable", checked=int(time.time()), tasks=[])
        if modes.resolve(root, host) != (config, grant):
            raise ValueError("Processing choice changed")
        with _LOCK:
            _RECENT[root, revision] = deepcopy(result)
            _RECENT.move_to_end((root, revision))
            while len(_RECENT) > 32:
                _RECENT.popitem(last=False)
        return result
    finally:
        with _LOCK:
            _RUNNING.discard(root)


def tick(root, host=None):
    """Coalesce background review while Studio is open. No offline queue or fallback."""
    state = modes.snapshot(root, host)
    if state["status"] == "ready" and (not state["last"] or time.time()-state["last"]["checked"] >= _INTERVAL):
        return run(root, host, expected=state["revision"])
