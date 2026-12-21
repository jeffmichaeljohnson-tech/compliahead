"""Session-only destination observations. Only a fresh host grant can allow delivery."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json


def _digest(value):
    return hashlib.sha256(json.dumps(value, separators=(",", ":")).encode()).digest()


@dataclass(frozen=True)
class _Scope:
    identity: bytes
    audiences: frozenset[bytes]
    visibilities: frozenset[str]
    publish: bool

    @classmethod
    def observed(cls, access):
        return cls(_digest((access.project, access.actor)), frozenset(_digest(a) for a in access.audiences),
                   access.visibilities, access.permission == "publish")


class ConnectionHealth:
    """Compare saved destinations with previously observed scope, never cache an Access object."""

    def __init__(self):
        self._scopes = {}

    def compare(self, saved, entries, discovery, now):
        keep = {}
        results = {}
        for key, selection in saved.items():
            before = self._scopes.get((key, selection))
            entry = entries.get(key)
            expires = None
            if discovery != "available":
                state = discovery
            elif entry is None:
                state = "lost" if before else "missing"
            elif entry.permission == "revoked":
                state = "revoked"
            elif entry.expires <= now:
                state = "expired"
            else:
                current = _Scope.observed(entry)
                expires = entry.expires
                if before and before.identity != current.identity:
                    state = "identity_changed"
                elif not current.publish:
                    state = "reduced" if before and before.publish else "read_only"
                elif before and before.publish and (not before.audiences <= current.audiences
                                                    or not before.visibilities <= current.visibilities):
                    state = "narrowed"
                else:
                    state = "expiring" if expires - now <= 300 else "reported"
                # A reduction remains visible until the prior scope returns or the account is reselected.
                if before is None or state in ("reported", "expiring"):
                    before = current
            if before is not None:
                keep[key, selection] = before
            results[key] = dict(health=state, expires=expires)
        self._scopes = keep
        return results
