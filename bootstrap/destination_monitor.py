"""Opt-in observations for one running Studio, bound to its current local host and selections.

An account_source with local_only=True promises a fast, thread-safe local read
of preauthorized grants. The monitor never signs in, renews or issues grants.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid

from bootstrap.connection_health import ConnectionHealth
from bootstrap.monitor_preferences import MonitorPreferences, binding, identity


class DestinationMonitor:
    def __init__(self, registry, routes):
        self.registry = registry
        self.routes = routes
        self.preferences = MonitorPreferences(registry.root)
        self._restore = True
        self._lock = threading.Lock()
        self._reset()

    def _reset(self):
        self._session = uuid.uuid4().hex
        self._offered = None
        self._source = None
        self._selection = None
        self._running = False
        self._health = ConnectionHealth()
        self._checked = None
        self._status = "off"
        self._attention = 0
        self._observations = ()
        self._observed_host = None
        self._remembered = None

    def stop(self, *, forget=True):
        with self._lock:
            self._restore = False
            self._reset()
            if forget:
                self.preferences.save(None)

    def _scope(self):
        source = self.registry.source
        if not callable(source) or getattr(source, "local_only", False) is not True:
            return None, {}, None
        saved = {key: value for key, value in self.registry.selections().items()
                 if self.routes[key[0]] != "reference"}
        if not saved:
            return None, {}, None
        scoped = [(key, value, self.routes[key[0]]) for key, value in sorted(saved.items())]
        if getattr(source, "simulated", False) is True:
            scoped.append("simulated")
        digest = hashlib.sha256(json.dumps(scoped).encode()).hexdigest()
        return source, saved, digest

    def _current(self):
        try:
            source, saved, selection = self._scope()
            scope = binding(self.registry.root, source, selection) if source is not None else None
            preference = self.preferences.load()
        except Exception:
            self._reset()
            self._restore = False
            raise
        if self._source is not None and (self._source is not source or selection != self._selection
                                        or self._remembered and (preference != scope or self._remembered != scope)):
            self._reset()
        if self._offered is not source:
            self._offered = source
            self._session = uuid.uuid4().hex
        if self._restore and preference and preference == scope:
            self._source, self._selection, self._remembered = source, selection, scope
            self._status = "pending"
        self._restore = False
        revision = hashlib.sha256((self._session + selection + (scope or "")).encode()).hexdigest() if selection else None
        return source, saved, selection, revision, scope, preference

    def view(self):
        with self._lock:
            source, saved, _, revision, scope, preference = self._current()
            return dict(available=source is not None, count=len(saved), revision=revision,
                        can_remember=bool(scope), remembered=bool(self._remembered),
                        paused=bool(preference and self._source is None),
                        enabled=self._source is not None, checked_at=self._checked,
                        status=self._status, attention=self._attention)

    def coverage(self):
        """Summarize the last opted-in check. Never ask a host to enumerate accounts here."""
        with self._lock:
            source, _, _, _, _, preference = self._current()
            mode = "simulated" if getattr(source, "simulated", False) is True else "local"
            if self._source is None:
                status = "paused" if preference else "off" if source else "unavailable"
                return dict(status=status, source=mode, checked_at=None, observations=[])
            status = self._status
            now = time.time()
            if self._checked is not None:
                if self._observed_host is None or self._observed_host != identity(source):
                    status = "unavailable"
                elif not 0 <= now - self._checked < 90:
                    status = "stale"
            rows = []
            if status in ("current", "review"):
                for provider, state, expiry in self._observations:
                    if expiry is not None and expiry <= now:
                        state, status = "expired", "review"
                    rows.append((provider, state))
            return dict(status=status, source=mode, checked_at=self._checked, observations=rows)

    def start(self, *, authorized, revision, remember=False):
        with self._lock:
            source, saved, selection, expected, scope, preference = self._current()
            if (authorized is not True or source is None or revision != expected or self._source is not None
                    or type(remember) is not bool or remember and scope is None or preference):
                raise ValueError("Refresh the saved destination selection")
        if remember:
            try:
                entries = self.registry.host_entries(source)
            except Exception:
                raise ValueError("Refresh host permissions") from None
            host = identity(source)
            if not host or any(key not in entries or (entries[key].project, entries[key].actor) != host[1:]
                               or entries[key].permission == "revoked" or entries[key].expires <= time.time()
                               for key in saved):
                raise ValueError("Refresh host permissions")
        with self._lock:
            _, _, _, expected, _, preference = self._current()
            if expected != revision or self._source is not None or preference:
                raise ValueError("Refresh the saved destination selection")
            if remember:
                self.preferences.save(scope)
                self._remembered = scope
            self._source = source
            self._selection = selection
            self._status = "pending"
        self.refresh()

    def refresh(self):
        with self._lock:
            if self._running or self._source is None and not self._restore:
                return
            source, saved, *_ = self._current()
            if self._source is None:
                return
            self._running = True
            session = self._session
            context = identity(source)
        try:
            entries = self.registry.host_entries(source)
            discovery = "available"
        except Exception:
            entries, discovery = {}, "unavailable"
        with self._lock:
            if session != self._session:
                return
            self._running = False
            self._current()
            if session != self._session:
                return
            if self._remembered and discovery == "available":
                host = identity(source)
                if not host or any((entries[key].project, entries[key].actor) != host[1:]
                                   for key in saved if key in entries):
                    self._reset()
                    return
            now = time.time()
            if context != identity(source) or (context and any(
                    (entry.project, entry.actor) != context[1:] for entry in entries.values())):
                entries, discovery = {}, "unavailable"
            observations = self._health.compare(saved, entries, discovery, now)
            self._observed_host = context
            self._observations = tuple((provider, row["health"], row["expires"])
                                       for (provider, _), row in observations.items())
            self._attention = sum(item["health"] not in ("reported", "read_only")
                                  for item in observations.values())
            self._status = "unavailable" if discovery != "available" else "review" if self._attention else "current"
            self._checked = int(now)
