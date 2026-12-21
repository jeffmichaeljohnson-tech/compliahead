"""Destination-specific local corrections. A fingerprint is never evidence of permission."""
from collections import defaultdict
from bootstrap.creator_connections import ROUTES
from bootstrap.media_replacements import _PERMISSIONS, _revision, proposals
from bootstrap.release_assets import EvidenceIndex

LIMIT = 4096
FILENAME = "media-correction.zip"


def asset_id(item):
    return _revision(item["path"], item["digest"])


def destination_id(key, selection):
    return _revision(*key, selection)


def decide(row, prior, scope):
    """Keep the first usable wording as a reference until it is restored."""
    baseline = prior[0] if prior else ""
    if row["status"] == "prepared":
        wording = _revision(row["credits"])
        if not baseline or baseline == wording:
            return [wording, "original", ""]
        kind, choice = "credit", row["revision"]
    elif (set(row["reasons"]) <= _PERMISSIONS and row["replacement"]
          and (baseline or "evidence_expired" in row["reasons"])):
        kind, choice = "substitute", row["replacement"]["revision"]
    else:
        return [baseline, "review", ""] if baseline else None
    return [baseline, kind, _revision("correction-v1", scope, kind, choice, baseline)]


def prepare(items, index, selections, old, scope, *, now=None, eligible=None):
    """Only compare recorded uses and previously matched pairs in this selection."""
    paths = defaultdict(list)
    by_id = {}
    for item in items:
        identity = asset_id(item)
        by_id[identity] = item
        paths[item["digest"]].append(identity)
    records, selected = defaultdict(list), defaultdict(set)
    total = 0
    for entry in index.records:
        key = entry.destination, entry.account
        if entry.asset_sha256 not in paths:
            continue
        records[entry.asset_sha256].append(entry)
        if key in selections and ROUTES[key[0]] in ("video", "website"):
            group = selected[key]
            size = len(group)
            group.update(paths[entry.asset_sha256])
            total += len(group) - size
            if total > LIMIT:
                raise ValueError("Too many media matches")
    history, held = {}, set()
    for key, selection in selections.items():
        if ROUTES[key[0]] not in ("video", "website"):
            continue
        use = destination_id(key, selection)
        previous = old.get(use, {})
        ids = selected[key] | (by_id.keys() & previous.keys())
        if not ids:
            continue
        total += len(ids) - len(selected[key])
        if total > LIMIT:
            raise ValueError("Too many media matches")
        inputs = sorted((by_id[k] for k in ids), key=lambda r: r["path"])
        digests = {item["digest"] for item in inputs}
        subset = EvidenceIndex(tuple(record for digest in digests for record in records[digest]))
        for row in proposals(inputs, subset, *key, selection, now=now):
            if eligible is not None and row["status"] == "prepared":
                eligible.add((use, row["revision"]))
            identity = asset_id(row)
            plan = decide(row, previous.get(identity), scope)
            if plan:
                history.setdefault(use, {})[identity] = plan
            if (row["status"] == "review" and (not plan or plan[1] != "substitute")
                    and (plan or row["reasons"] != ["unresolved"])):
                held.add(identity)
    return history, held


def attach(rows, history, scope):
    """Materialize only fresh drafts that match a worker decision for this account."""
    for row in rows:
        prior = history.get(asset_id(row))
        if not prior or prior[1] not in ("credit", "substitute") or decide(row, prior, scope) != prior:
            continue
        alt = row["replacement"] if prior[1] == "substitute" else None
        row["correction"] = dict(kind=prior[1], revision=prior[2], path=(alt or row)["path"],
                                 credits=(alt or row)["credits"])


def archive(connections, key, selection, original, chosen):
    """Use the normal launch gates for the exact outgoing file and destination."""
    from bootstrap.launch_review import _id, review_launch
    target = _id(*key, selection)
    file_id = _id(chosen["path"], chosen["digest"], chosen["documents"])
    def current():
        plans = {}
        review_launch(connections, accounts=[target], files=[file_id], software=[], draft="",
                      text_only=False, bundle_plans=plans)
        if target not in plans:
            raise ValueError("Refresh the project review")
        return plans[target]
    plan = current()
    correction = original["correction"]
    if (not plan or plan.public["swaps"] or plan.public["credits"] != correction["credits"]
            or plan.media[0]["digest"] != chosen["digest"]):
        raise ValueError("Review the current launch")
    proof = plan.evidence
    proof["correction"] = correction["kind"]
    proof["assets"][0].update(original_sha256=original["digest"],
                              substituted=correction["kind"] == "substitute")
    body = plan.archive(connections.root)
    if current().public != plan.public:
        raise ValueError("Launch changed")
    return body
