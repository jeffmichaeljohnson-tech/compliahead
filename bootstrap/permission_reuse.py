"""Read-through media permissions for explicitly linked projects on a trusted host."""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import time

from bootstrap.attribution_library import AttributionLibrary
from bootstrap.creator_connections import CreatorConnections, ROUTES
from bootstrap.release_assets import EvidenceIndex, EvidenceStatus


@dataclass(frozen=True)
class ReuseGrant:
    """The host confirms the terms cover this target project and this exact use.

    Keep this in the host session. Browser input cannot select a source workspace.
    Both selections and the original evidence must remain current.
    """
    source: Path
    target: Path
    project: str
    actor: str
    provider: str
    account: str
    asset_digest: str
    evidence_id: str
    source_selection: str
    target_selection: str
    expires: int
    revision: str

    @classmethod
    def issue(cls, source, target, *, project, actor, evidence, expires, revision):
        source, target = Path(source).absolute(), Path(target).absolute()
        key = evidence.destination, evidence.account
        if (source == target or type(expires) is not int or expires <= time.time()
                or not all(type(v) is str and v.strip() for v in (project, actor, revision))
                or ROUTES.get(key[0]) not in ("website", "video") or ROUTES[key[0]] not in evidence.uses
                or evidence.status not in (EvidenceStatus.LICENSED, EvidenceStatus.OWNERSHIP_DECLARED)):
            raise ValueError("Choose current, scoped media evidence and a separate project")
        return cls(source, target, project, actor, *key, evidence.asset_sha256, evidence.fingerprint(),
                   CreatorConnections(source).selections()[key], CreatorConnections(target).selections()[key],
                   expires, revision)


def effective_index(connections, *, project=None, actor=None):
    """Resolve existing evidence without copying records into another project's library."""
    local = AttributionLibrary(connections.root).index()
    if connections.reuse_source is None:
        return local
    try:
        grants = connections.reuse_source()
        if type(grants) is not tuple or len(grants) > 256:
            raise ValueError("Invalid permission session")
        selected = connections.selections()
        live = connections._live() if grants else {}
        imported, sources = set(), {}
        for grant in grants:
            if type(grant) is not ReuseGrant:
                raise ValueError("Unknown media permission")
            key = grant.provider, grant.account
            access = live.get(key)
            route = ROUTES.get(grant.provider)
            if (grant.target != connections.root or grant.source == grant.target
                    or project is not None and grant.project != project
                    or actor is not None and grant.actor != actor
                    or type(grant.expires) is not int or grant.expires <= time.time()
                    or not grant.revision or not grant.source_selection or not grant.target_selection
                    or selected.get(key) != grant.target_selection or not access
                    or access.actor != grant.actor or access.project != grant.project
                    or route not in ("website", "video")):
                continue
            if grant.source not in sources:
                if len(sources) >= 16:
                    raise ValueError("Too many linked projects")
                sources[grant.source] = (CreatorConnections(grant.source).selections(),
                                         AttributionLibrary(grant.source).index())
            saved, index = sources[grant.source]
            if saved.get(key) != grant.source_selection:
                continue
            match = index.match(grant.asset_digest, route, destination=grant.provider, account=grant.account)
            if (match.status not in (EvidenceStatus.LICENSED, EvidenceStatus.OWNERSHIP_DECLARED)
                    or match.fingerprint() != grant.evidence_id or route not in match.uses):
                continue
            # Keep the local record when both projects already have identical evidence.
            if match in local.records:
                continue
            expiry = datetime.fromtimestamp(min(access.expires, grant.expires), timezone.utc)
            if match.expires_at:
                expiry = min(expiry, match.expires_at)
            if expiry.timestamp() <= time.time():
                continue
            identity = json.dumps([str(grant.source), grant.evidence_id, grant.revision, grant.actor,
                                   grant.project, grant.source_selection, grant.target_selection, access.revision])
            ref = "Linked permission " + sha256(identity.encode()).hexdigest()
            imported.add(replace(match, reference=ref, uses=frozenset({route}), expires_at=expiry))
        return EvidenceIndex(local.records + tuple(sorted(imported, key=lambda item: item.fingerprint())))
    except Exception as error:
        raise PermissionError("Linked permission unavailable") from error
