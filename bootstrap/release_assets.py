"""Prepare a reversible release package from internally established asset evidence."""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from enum import Enum
from hashlib import sha256
from io import BytesIO
import json
import re
from zipfile import ZIP_STORED, ZipFile, ZipInfo


ATTRIBUTION_FILENAME = "ATTRIBUTION.txt"
HTML_CREDIT_FILENAME = "ATTRIBUTION.html"


class EvidenceStatus(Enum):
    OWNERSHIP_DECLARED = "ownership_declared"
    LICENSED = "licensed"
    UNRESOLVED = "unresolved"
    CONFLICT = "conflict"


class ReleasePreparationError(ValueError):
    def __init__(self, *reasons: str) -> None:
        self.reasons = reasons
        super().__init__(", ".join(reasons))


@dataclass(frozen=True)
class Asset:
    name: str
    data: bytes

    @property
    def digest(self) -> str:
        return sha256(self.data).hexdigest()

    def __post_init__(self) -> None:
        if (
            not isinstance(self.name, str)
            or not self.name
            or not self.name.isprintable()
            or self.name != self.name.strip()
            or self.name.endswith(".")
            or any(character in self.name for character in "/\\:")
            or self.name.casefold() in (ATTRIBUTION_FILENAME.casefold(), HTML_CREDIT_FILENAME.casefold())
        ):
            raise ValueError("Asset must have a single filename distinct from attribution")
        if not isinstance(self.data, bytes):
            raise TypeError("Asset data must be immutable bytes")
        if not self.data:
            raise ValueError("Asset data must be nonempty")


@dataclass(frozen=True)
class RightsEvidence:
    """A caller's evidence for one asset. Each use names an exact release purpose."""

    status: EvidenceStatus
    reference: str
    uses: frozenset[str] = frozenset()
    attribution: str | None = None
    allows_modifications: bool = False
    requires_attribution: bool = False
    account: str | None = None
    expires_at: datetime | None = None
    asset_sha256: str | None = None
    destination: str | None = None
    origin: str = "trusted"

    def __post_init__(self) -> None:
        if self.origin not in ("trusted", "creator") or (
            self.origin == "creator" and self.status not in (EvidenceStatus.OWNERSHIP_DECLARED, EvidenceStatus.UNRESOLVED)
        ):
            raise ValueError("Invalid evidence source")
        if not isinstance(self.status, EvidenceStatus):
            raise TypeError("Evidence status must be an EvidenceStatus")
        if not isinstance(self.reference, str):
            raise TypeError("Evidence reference must be text")
        if not isinstance(self.uses, frozenset) or any(
            not isinstance(use, str) or not use.strip() for use in self.uses
        ):
            raise TypeError("Evidence uses must be a frozenset of release purposes")
        if self.attribution is not None:
            if not isinstance(self.attribution, str):
                raise TypeError("Attribution must be text")
            self.attribution.encode("utf-8")
        if type(self.allows_modifications) is not bool or type(self.requires_attribution) is not bool:
            raise TypeError("Evidence conditions must be boolean")
        if self.account is not None and (not isinstance(self.account, str) or not self.account.strip()):
            raise ValueError("Evidence account must be a nonempty identifier")
        if self.expires_at is not None:
            _utc_instant(self.expires_at)
        if self.asset_sha256 is not None and not re.fullmatch("[0-9a-f]{64}", self.asset_sha256):
            raise ValueError("Invalid asset digest")
        if self.destination is not None and (not isinstance(self.destination, str) or not self.destination.strip()):
            raise ValueError("Invalid destination")

    def fingerprint(self) -> str:
        """Track permission changes even when the exported bytes stay the same."""
        fields = dict(vars(self), status=self.status.value, uses=sorted(self.uses),
                      expires_at=_utc_instant(self.expires_at).isoformat() if self.expires_at else None)
        return sha256(json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True)
class AssetOption:
    asset: Asset
    evidence: RightsEvidence
    modified: bool = False
    is_paid: bool = False
    material_change: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.asset, Asset) or not isinstance(self.evidence, RightsEvidence):
            raise TypeError("Asset option requires asset bytes and their evidence")
        if any(type(condition) is not bool for condition in (self.modified, self.is_paid, self.material_change)):
            raise TypeError("Asset option conditions must be boolean")


@dataclass(frozen=True)
class EvidenceIndex:
    """One workspace snapshot. Match by content, then by destination and account."""

    records: tuple[RightsEvidence, ...]

    def __post_init__(self) -> None:
        if type(self.records) is not tuple or any(
            type(item) is not RightsEvidence or not item.asset_sha256 for item in self.records
        ):
            raise ValueError("Every library entry requires an asset digest")

    def lookup(self, asset: Asset, use: str, *, destination: str, account: str,
               modified: bool = False, is_paid: bool = False, material_change: bool = False) -> AssetOption:
        selected = self.match(asset.digest, use, destination=destination, account=account)
        return AssetOption(asset, selected, modified, is_paid, material_change)

    def match(self, digest: str, use: str, *, destination: str, account: str) -> RightsEvidence:
        if type(digest) is not str or not re.fullmatch("[a-f0-9]{64}", digest):
            raise ValueError("Invalid media fingerprint")
        if not all(type(v) is str and v.strip() for v in (use, destination, account)):
            raise ValueError("An exact destination, account and purpose are required")
        matches = set()
        for entry in self.records:
            if entry.asset_sha256 != digest:
                continue
            if entry.destination not in (None, destination) or entry.account not in (None, account):
                continue
            if entry.uses and use not in entry.uses:
                continue
            if entry.status == EvidenceStatus.CONFLICT:
                return entry
            if entry.destination == destination and entry.account == account:
                matches.add(entry)
        # A matching trusted license resolves the creator's pending copy without
        # overwriting its history. Any difference in terms still needs review.
        for item in tuple(matches):
            if item.origin == "creator" and item.status == EvidenceStatus.UNRESOLVED:
                confirmed = replace(item, origin="trusted", status=EvidenceStatus.LICENSED)
                if confirmed in matches:
                    matches.remove(item)
        if len(matches) == 1:
            selected = matches.pop()
        else:
            state = EvidenceStatus.CONFLICT if matches else EvidenceStatus.UNRESOLVED
            selected = RightsEvidence(state, "", asset_sha256=digest, destination=destination, account=account)
        return selected


@dataclass(frozen=True)
class PreparedRelease:
    primary: AssetOption
    selected: AssetOption
    use: str
    data: bytes
    account: str | None = None
    primary_unavailable_reason: str | None = None
    destination: str | None = None

    @property
    def substituted(self) -> bool:
        return self.selected != self.primary

    def restore(self, evidence: RightsEvidence | None = None, *, now: datetime | None = None) -> PreparedRelease:
        """Recheck the primary for this purpose and prepare it with current evidence."""
        primary = self.primary if evidence is None else replace(self.primary, evidence=evidence)
        return prepare_release(primary, self.use, account=self.account, now=now, destination=self.destination)


def _utc_instant(instant: datetime) -> datetime:
    if not isinstance(instant, datetime) or instant.utcoffset() is None:
        raise ValueError("Evidence times must be timezone aware")
    return instant.astimezone(timezone.utc)


def _unavailable_reason(option: AssetOption, use: str, account: str | None, now: datetime,
                        destination: str | None) -> str | None:
    evidence = option.evidence
    if evidence.status in (EvidenceStatus.CONFLICT, EvidenceStatus.UNRESOLVED):
        return evidence.status.value
    if not evidence.reference.strip():
        return "evidence_reference_required"
    if evidence.destination != destination:
        return "destination_permission_required"
    if destination is not None and (not evidence.asset_sha256 or not account or not evidence.account):
        return "asset_binding_required"
    if evidence.asset_sha256 is not None and evidence.asset_sha256 != option.asset.digest:
        return "asset_changed"
    if evidence.account is not None and evidence.account != account:
        return "account_permission_required"
    if evidence.expires_at is not None and now >= _utc_instant(evidence.expires_at):
        return "evidence_expired"
    if evidence.status is EvidenceStatus.LICENSED:
        if use not in evidence.uses:
            return "use_permission_required"
        if option.modified and not evidence.allows_modifications:
            return "modification_permission_required"
    elif evidence.uses and use not in evidence.uses:
        return "use_permission_required"
    if evidence.requires_attribution and not (evidence.attribution or "").strip():
        return "attribution_required"
    return None


def _archive(option: AssetOption, use: str) -> bytes:
    from bootstrap.media_credits import _credit
    output = BytesIO()
    contents = [(option.asset.name, option.asset.data)]
    attribution = _credit(option.evidence.attribution)
    if attribution:
        contents.append((ATTRIBUTION_FILENAME, attribution.encode("utf-8")))
        if use == "website" and option.evidence.destination == "website":
            from bootstrap.export_attribution import website_fragment
            contents.append((HTML_CREDIT_FILENAME, website_fragment(attribution).encode("ascii")))
    with ZipFile(output, "w", compression=ZIP_STORED) as archive:
        for name, data in contents:
            entry = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data)
    return output.getvalue()


def prepare_release(
    primary: AssetOption, use: str, alternates: tuple[AssetOption, ...] = (),
    *, account: str | None = None, now: datetime | None = None, destination: str | None = None,
) -> PreparedRelease:
    """Select the primary or the first separately cleared alternate in caller order."""
    if not isinstance(use, str) or not use.strip():
        raise ReleasePreparationError("release_purpose_required")
    if not isinstance(primary, AssetOption):
        raise TypeError("Release requires a primary asset option")
    if account is not None and (not isinstance(account, str) or not account.strip()):
        raise ReleasePreparationError("release_account_required")
    now = datetime.now(timezone.utc) if now is None else _utc_instant(now)
    primary_reason = _unavailable_reason(primary, use, account, now, destination)
    if primary_reason is None:
        return PreparedRelease(primary, primary, use, _archive(primary, use), account=account, destination=destination)

    reasons = [primary_reason]
    for alternate in alternates:
        if not isinstance(alternate, AssetOption):
            raise TypeError("Release alternates must be asset options")
        if alternate.asset.data == primary.asset.data:
            reasons.append("alternate_requires_distinct_asset")
            continue
        if alternate.is_paid or alternate.material_change:
            reasons.append("alternate_requires_explicit_selection")
            continue
        reason = _unavailable_reason(alternate, use, account, now, destination)
        if reason is None:
            return PreparedRelease(
                primary, alternate, use, _archive(alternate, use), account=account,
                primary_unavailable_reason=primary_reason, destination=destination,
            )
        reasons.append(reason)
    raise ReleasePreparationError(*reasons)
