"""Compare two read-only Nomos status results without printing paths or changing the ledger.

Supply a JSON array [before, after] on stdin. Alert identity includes its full text,
not a file's contents. Nomos omits some leased changes. Independently verify release
bytes. Exit 1 for current alerts and 2 for unusable evidence or a different checkpoint.
"""
from collections import Counter
import json
import os
import sys

_FILE_ALERTS = {"RED_FLAG_ROGUE_FILE", "RED_FLAG_FILE_MODIFIED", "RED_FLAG_FILE_DELETED",
                "RED_FLAG_HARDLINK_INJECTION"}
_LIMIT = 16 * 1024 * 1024


def _read(snapshot):
    if not isinstance(snapshot, dict):
        raise ValueError
    alerts = snapshot.get("alerts")
    paths = snapshot.get("active_write_lease")
    if not all(isinstance(rows, list) and all(isinstance(v, str) and v for v in rows)
               for rows in (alerts, paths)):
        raise ValueError
    for name in paths:
        if (any(c in name for c in "*?[]\\") or not name.isprintable()
                or any(part in ("", ".", "..") for part in name.split("/"))):
            raise ValueError
    if len(paths) != len(set(paths)) or snapshot.get("status") != ("DRIFT_DETECTED" if alerts else "CLEAN"):
        raise ValueError
    seq, root = snapshot.get("seq_no"), snapshot.get("merkle_root")
    if type(seq) is not int or seq < 0 or not isinstance(root, str) or not root:
        raise ValueError
    return (seq, root), Counter(alerts), set(paths)


def _path(alert):
    kind, _, name = alert.partition(":")
    return name if kind in _FILE_ALERTS and name else None


def compare(before, after):
    anchor, old, prior = _read(before)
    current_anchor, current, scope = _read(after)
    if anchor != current_anchor:
        raise ValueError("Different checkpoint")
    groups = Counter(unchanged=sum((current & old).values()), no_longer_reported=sum((old - current).values()),
                     newly_visible_after_lease_change=0, added=0)
    for alert, count in (current - old).items():
        if _path(alert) in prior - scope:
            groups["newly_visible_after_lease_change"] += count
        else:
            groups["added"] += count
    locations = Counter(in_scope=0, outside_scope=0, unclassified=0)
    for alert, count in current.items():
        name = _path(alert)
        group = "unclassified" if name is None else "in_scope" if name in scope else "outside_scope"
        locations[group] += count
    return dict(status=after["status"], previous_count=sum(old.values()), current_count=sum(current.values()),
                comparison=dict(groups), current_locations=dict(locations), lease_changed=prior != scope,
                release_verified=False)


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def main():
    os.umask(0o077)
    try:
        raw = sys.stdin.buffer.read(_LIMIT + 1)
        if len(raw) > _LIMIT:
            raise ValueError
        pair = json.loads(raw, object_pairs_hook=_unique)
        if not isinstance(pair, list) or len(pair) != 2:
            raise ValueError
        report = compare(*pair)
    except (OSError, ValueError, RecursionError):
        print(json.dumps(dict(status="unavailable", release_verified=False)))
        return 2
    print(json.dumps(report, sort_keys=True))
    return int(bool(report["current_count"]))


if __name__ == "__main__":
    raise SystemExit(main())
