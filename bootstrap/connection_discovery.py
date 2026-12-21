"""Offer current, already authorized accounts without asking the creator to enter IDs."""
from __future__ import annotations

import hashlib
import json
import time
import uuid


class AccountChoices:
    def __init__(self):
        self.session = uuid.uuid4().hex

    def option(self, access):
        values = (self.session, access.provider, access.account, access.project, access.actor,
                  access.permission, access.revision, sorted(access.audiences), sorted(access.visibilities))
        return hashlib.sha256(json.dumps(values).encode()).hexdigest()

    def add(self, registry, choice):
        if type(choice) is not str or len(choice) != 64:
            raise ValueError("Refresh available accounts")
        try:
            candidates = registry._live()
        except Exception:
            raise ValueError("Refresh available accounts") from None
        for key, access in candidates.items():
            if self.option(access) == choice and access.expires > time.time():
                registry.select(*key, enabled=True)
                return
        raise ValueError("Refresh available accounts")
