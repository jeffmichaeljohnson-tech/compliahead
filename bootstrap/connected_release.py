"""Coordinate a creator's saved destination with fresh host access and local evidence."""
from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable

from apps.autopilot.workspace_scope import load_saved_autopilot_settings
from bootstrap.attribution_library import AttributionLibrary
from bootstrap.creator_connections import CreatorConnections, ROUTES
from bootstrap.policy_monitor import StaleReview
from bootstrap.policy_review import release_context
from bootstrap.permission_reuse import effective_index
from bootstrap.release_assets import (Asset, AssetOption, EvidenceIndex, EvidenceStatus, RightsEvidence,
                                      ReleasePreparationError)
from bootstrap.release_decision import (Decision, Delivery, PersonalException, Release, Review, Rule,
                                        dispatch_delivery, prepare_delivery)


@dataclass(frozen=True)
class SourceAsset:
    asset: Asset
    modified: bool = False
    is_paid: bool = False
    material_change: bool = False


Source = Callable[[], tuple[Release, SourceAsset, tuple[SourceAsset, ...]]]


class ConnectedRelease:
    """Trusted host adapter. Browser requests cannot choose the policy or sender."""

    def __init__(self, connections: CreatorConnections, policy: Callable[[Release], Review]):
        self.connections = connections
        self.root: Path = connections.root
        self.library = AttributionLibrary(self.root)
        self.policy = policy

    def _load(self, source: Source, *, actor=None):
        settings = load_saved_autopilot_settings(self.root)
        if not settings["configured"] or settings["watch_scope"] != "all_files":
            raise PermissionError("Project review needs a confirmed scope")
        draft, primary, alternatives = source()
        if (not draft.destination or ROUTES.get(draft.destination) != draft.route
                or (draft.destination, draft.account) not in self.connections.selections()):
            raise PermissionError("Select the destination in Studio")
        index = effective_index(self.connections, project=draft.project, actor=actor)
        from apps.autopilot.credit_monitor import project_media
        inventory = project_media(self.root)
        if inventory["status"] != "ready":
            raise ReleasePreparationError("media_incomplete")
        conflicts = {row["digest"] for row in inventory["items"] if row["document_review"]}
        if conflicts:
            index = EvidenceIndex(index.records + tuple(
                RightsEvidence(EvidenceStatus.CONFLICT, "Review associated documents", asset_sha256=digest)
                for digest in sorted(conflicts)))

        def resolve(item: SourceAsset) -> AssetOption:
            return index.lookup(item.asset, draft.route, destination=draft.destination, account=draft.account,
                                modified=item.modified, is_paid=item.is_paid, material_change=item.material_change)
        return draft, resolve(primary), tuple(resolve(item) for item in alternatives)

    def _permission(self, outgoing: Release, actor: str, *, handoff: bool = False):
        grant = self.connections.grant(outgoing, actor)
        revision, checks = release_context(self.root, outgoing.destination, outgoing.route, handoff=handoff,
                                           account=outgoing.account)
        if grant and revision:
            grant = replace(grant, revision=grant.revision + "." + revision)
        return grant, checks

    def _review(self, outgoing: Release, *, handoff: bool = False) -> Review:
        review = self.policy(outgoing)
        # Only the fresh account source may supply the grant, even when a cached
        # review still contains one from a different session.
        try:
            grant, checks = self._permission(outgoing, review.actor, handoff=handoff)
        except StaleReview as error:
            code = str(error)
            if code not in {"CHECK_WEBSITE_UNAVAILABLE", "CHECK_WEBSITE_VERSION", "CHECK_WEBSITE_SELECTION"}:
                raise
            return replace(review, grant=None, rules=review.rules + (Rule(code, "required", False),))
        confirmed = {rule.code for rule in review.rules if rule.owner in ("required", "platform", "organization")
                     and rule.satisfied is True}
        missing = tuple(Rule("CHECK_" + code, "required", False) for code in checks if code not in confirmed)
        return replace(review, grant=grant, rules=review.rules + missing)

    def preflight(self, plans):
        """Preview each account without invoking any sender."""
        from bootstrap.launch_preflight import preflight
        return preflight(self, plans)

    def deliver_selected(self, plans, reviewed, senders):
        """Recheck the reviewed releases selected by the host."""
        from bootstrap.launch_preflight import deliver_selected
        return deliver_selected(self, plans, reviewed, senders)

    def prepare(self, source: Source, exception: PersonalException | None = None) -> Delivery:
        return prepare_delivery(self.root, *self._load(source), self._review, exception)

    def dispatch(self, expected: Delivery, source: Source, sender: Callable[[bytes], bool],
                 exception: PersonalException | None = None) -> Decision:
        def current_source():
            return self._load(source, actor=expected.review.actor)

        return dispatch_delivery(self.root, expected, current_source, self._review, sender, exception,
                                 handoff_policy=lambda release: self._review(release, handoff=True))
