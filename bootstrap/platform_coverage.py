"""Local capabilities for Studio. Tracking an account never gives a host permission."""
from hashlib import sha256
import json
import time
import uuid

from bootstrap.connector_check import local_report
from bootstrap.creator_connections import ROUTES, catalog
from bootstrap.editor_status import observations


def _scan(registry, saved):
    report = local_report(registry)
    if not report:
        return "unconfigured", {}, None
    context, simulated, entries = report
    now = time.time()
    active = {k: v for k, v in entries.items() if v.expires > now and v.permission != "revoked"}
    material = [context, simulated, sorted(saved.items()), sorted(
        (registry.choices.option(row), row.expires) for row in active.values())]
    revision = sha256(json.dumps(material, separators=(",", ":")).encode()).hexdigest()
    return ("simulated" if simulated else "local"), active, revision


def snapshot(registry):
    saved = registry.selections()
    source = registry.source
    try:
        state, active, revision = _scan(registry, saved)
    except Exception:
        state, active, revision = "unavailable", {}, None
    if registry.source is not source or registry.selections() != saved:
        raise ValueError("Refresh destinations")
    rows = []
    for item in catalog():
        provider = item["id"]
        selected = {key for key in saved if key[0] == provider}
        reported = {key for key in active if key[0] == provider}
        rows.append(dict(item, saved=len(selected), matched=len(selected & reported),
                         available=len(reported - selected)))
    candidates = [dict(provider=k[0], account=k[1], choice=registry.choices.option(active[k]))
                  for k in sorted(active.keys() - saved.keys())]
    return dict(coverage=rows, source=state, revision=revision, candidates=candidates,
                editors=observations(registry.root), capacity=512-len(saved))


def add(registry, payload):
    """Only explicit selections from an unchanged, already consented local report."""
    if (set(payload) != {"action", "revision", "choices"} or payload["action"] != "add_destinations"
            or type(payload["revision"]) is not str or len(payload["revision"]) != 64
            or type(payload["choices"]) is not list or not 1 <= len(payload["choices"]) <= 512
            or any(type(v) is not str or len(v) != 64 for v in payload["choices"])
            or len(set(payload["choices"])) != len(payload["choices"])):
        raise ValueError("Choose current accounts")
    source = registry.source
    def apply(current):
        _, active, revision = _scan(registry, current)
        options = {registry.choices.option(v): k for k,v in active.items() if k not in current}
        if (source is not registry.source or not revision or revision != payload["revision"]
                or not set(payload["choices"]) <= options.keys()):
            raise ValueError("Refresh available destinations")
        for choice in payload["choices"]:
            key = options[choice]
            if active[key].expires <= time.time() or key[0] not in ROUTES:
                raise ValueError("Account expired")
            current[key] = uuid.uuid4().hex
    registry._change_selections(apply)
    return dict(added=len(payload["choices"]))


def agent_capabilities(root):
    """Small read-only editor context. No account IDs, evidence, creator text or provider calls."""
    from bootstrap import creator_standards
    from bootstrap.creator_connections import CreatorConnections
    saved = CreatorConnections(root).selections()
    level = creator_standards.draft_check(root, "")["level"]
    counts = {route: sum(1 for p, _ in saved if ROUTES[p] == route)
              for route in ("website", "video", "reference")}
    return dict(standard=level, saved_by_route=counts, publication_authorized=False)
