"""Local, reversible options for a launch. Never grant permission or modify originals."""
from pathlib import Path

from bootstrap.creator_connections import ROUTES
from bootstrap.media_replacements import _kind, proposals, package_copy, _PERMISSIONS

ARCHIVE = "replacement-draft.zip"
_GROUPS = {
    "permissions": _PERMISSIONS | {"conflict", "credit_text_review"},
    "media": {"DOCUMENT_REVIEW", "MEDIA_INCOMPLETE", "MEDIA_CHANGED", "EVIDENCE_UNAVAILABLE"},
    "access": {"ACCOUNT_CHANGED", "REFERENCE_ONLY", "HOST_CHECKS"},
    "policies": {"POLICY_REVIEW"},
    "scope": {"SCOPE_REQUIRED"},
    "provenance": {"GATE_4_UNSIGNED_SYNTHETIC_MEDIA", "GATE_4_ORIGINAL_REQUIRED",
                   "GATE_4_MEDIA_CONFLICT", "GATE_4_MEDIA_RECHECK"},
    "credits": {"MISSING_CREDITS"},
}


def alternative(connections, inventory, index, provider, account, key, files, draft,
                reasons, export, fingerprint):
    """Prepare one independent local option. Never replace a multi-file composition."""
    permission_reasons = set(reasons) - {"GATE_4_ORIGINAL_REQUIRED"}
    if len(files) != 1 or not permission_reasons or not permission_reasons <= _PERMISSIONS:
        return None, None
    original = inventory[files[0]]
    kind = _kind(original)
    if original["document_review"] or not kind:
        return None, None
    selection = connections.selections()[provider, account]
    if fingerprint(provider, account, selection) != key:
        raise ValueError("Selection changed")
    # Bound candidate matching even for large inventories. Only consider media
    # with evidence for this destination. The proposal engine checks exact use.
    known = {e.asset_sha256 for e in index.records
             if e.destination == provider and e.account == account}
    folder = Path(original["path"]).parent
    candidates = sorted((item for item in inventory.values()
                         if item["digest"] in known and item["digest"] != original["digest"]
                         and not item["document_review"] and _kind(item) == kind),
                        key=lambda item: (Path(item["path"]).parent != folder, item["path"]))
    if not candidates:
        return None, None
    rows = proposals([original, *candidates[:128]], index, provider, account, selection)
    choice = rows[0]["replacement"]
    if not choice:
        return None, None
    from bootstrap.launch_review import _project
    from bootstrap.media_provenance import Selection
    chosen = next(item for item in candidates if item["path"] == choice["path"])
    digest = chosen["digest"]
    evidence = index.match(digest, ROUTES[provider], destination=provider, account=account)
    if _project(connections.root, provider, Selection.for_assets(provider, account, (digest,), (evidence,))):
        return None
    revision = fingerprint(ARCHIVE, key, files, draft, choice["revision"])
    preview = dict(original=original["path"], path=choice["path"],
                   credits=choice["credits"], revision=revision)
    if export != dict(filename=ARCHIVE, revision=revision):
        return preview, None
    data = package_copy(connections, provider, account, rows, choice["revision"])
    return preview, (ARCHIVE, data)


def summarize(rows):
    """Group follow-up work while keeping every original output decision intact."""
    groups = {}
    corrected = alternatives = existing = 0
    for row in rows:
        if row["status"] == "checked":
            existing += int(row["attribution"] == "present")
            continue
        if row.get("append") and row["reasons"] == ["MISSING_CREDITS"]:
            corrected += 1
            continue
        if row.get("alternative") or row.get("bundle", {}).get("swaps"):
            alternatives += 1
        for reason in row["reasons"] or ["CHECK_UNAVAILABLE"]:
            group = next((name for name, codes in _GROUPS.items() if reason in codes), "project")
            targets = groups.setdefault(group, [])
            if row["id"] not in targets:
                targets.append(row["id"])
    return dict(corrected=corrected, alternatives=alternatives, existing=existing,
                decisions=[dict(topic=k, outputs=v) for k, v in groups.items()])
