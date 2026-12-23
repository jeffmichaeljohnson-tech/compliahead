"""Identify scoped inventory changes without exposing file contents or granting access."""
from hashlib import sha256
import json


def snapshot(status, inventory):
    """Use the exact inventory consumed by the review, including document decisions."""
    if status not in ("ready", "partial", "inactive", "unavailable"):
        raise ValueError("Unknown scan state")
    keys = [(key, item["document_review"]) for key, item in inventory.items()]
    encoded = json.dumps([status, keys], separators=(",", ":")).encode()
    return dict(status=status, revision=sha256(encoded).hexdigest())
