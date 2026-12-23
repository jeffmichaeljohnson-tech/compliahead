"""Local release checks. Only trusted application code supplies policy and transport.

A preview is never a capability. Dispatch reloads the exact bytes and the applicable
rules, then reserves one attempt per operation. No external network client lives here.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import time
from typing import Callable

from bootstrap.fs_atomic_writer import verify_no_symlink_ancestors


@dataclass(frozen=True)
class Release:
    project: str
    operation: str
    route: str
    account: str
    audience: str
    visibility: str
    description: str
    schedule: str
    content: bytes
    destination: str = ""

    def envelope(self) -> bytes:
        """Length-independent framing. A JSON line followed by the actual export."""
        fields = {k: v for k, v in vars(self).items() if k != "content"}
        if self.destination == "":
            # Preserve the framing and existing receipts of local-only operations.
            del fields["destination"]
        if (not all(type(v) is str and (v.strip() or k == "description") for k, v in fields.items())
                or self.route not in ("website", "video")
                or self.visibility not in ("public", "private", "unlisted")
                or type(self.content) is not bytes or not self.content):
            raise ValueError("INCOMPLETE_DESTINATION_OR_EXPORT")
        return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode() + b"\n" + self.content

    def fingerprint(self) -> str:
        return hashlib.sha256(self.envelope()).hexdigest()


@dataclass(frozen=True)
class Rule:
    code: str
    owner: str  # organization, platform, required, personal
    satisfied: bool | None


@dataclass(frozen=True)
class DestinationGrant:
    """A fresh host decision for a single destination, independent of asset rights."""
    destination: str
    project: str
    actor: str
    route: str
    account: str
    audience: str
    visibility: str
    permission: str
    revision: str
    expires: int

    def permits(self, release: Release, actor: str, now: int) -> bool:
        return (type(self.expires) is int and now < self.expires
                and type(self.revision) is str and bool(self.revision.strip())
                and self.permission == "publish" and bool(release.destination)
                and self.actor == actor
                and all(getattr(self, field) == getattr(release, field) for field in
                        ("destination", "project", "route", "account", "audience", "visibility")))


@dataclass(frozen=True)
class Review:
    actor: str
    role: str
    policy_revision: str
    release_digest: str
    valid_until: int
    rules: tuple[Rule, ...]
    valid_from: int = 0
    grant: DestinationGrant | None = None


@dataclass(frozen=True)
class PersonalException:
    actor: str
    policy_revision: str
    release_digest: str
    rule: str
    expires: int


@dataclass(frozen=True)
class Decision:
    status: str
    reasons: tuple[str, ...] = ()
    digest: str = ""
    revision: str = ""
    actor: str = ""
    role: str = ""
    valid_until: int = 0
    grant_revision: str = ""


def assess(release: Release, review: Review, now: int, exception: PersonalException | None = None) -> Decision:
    """Evaluate a trusted, destination-specific snapshot. Missing evidence never qualifies."""
    try:
        digest = release.fingerprint()
    except (TypeError, ValueError):
        return Decision("held", ("INCOMPLETE_DESTINATION_OR_EXPORT",))
    if (type(review) is not Review or type(now) is not int or type(review.valid_from) is not int
            or type(review.valid_until) is not int or not review.valid_from <= now < review.valid_until
            or review.release_digest != digest or review.role not in ("solo_owner", "team_publisher")
            or any(type(x) is not str or not x.strip() for x in (review.actor, review.policy_revision))
            or type(review.rules) is not tuple or not review.rules):
        return Decision("held", ("REVIEW_REQUIRED",))
    reasons, seen = [], set()
    expiry = review.valid_until
    grant_revision = ""
    if release.destination or review.grant is not None:
        if type(review.grant) is not DestinationGrant or not review.grant.permits(release, review.actor, now):
            return Decision("held", ("DESTINATION_PERMISSION_REQUIRED",))
        grant_revision = review.grant.revision
        expiry = min(expiry, review.grant.expires)
    for rule in review.rules:
        if (type(rule) is not Rule or rule.owner not in ("personal", "organization", "platform", "required")
                or type(rule.code) is not str or not rule.code.strip() or rule.code in seen):
            return Decision("held", ("INVALID_RULE_SET",))
        seen.add(rule.code)
        if rule.satisfied is True:
            continue
        if (rule.satisfied is False and rule.owner == "personal" and review.role == "solo_owner"
                and type(exception) is PersonalException and exception.actor == review.actor
                and exception.policy_revision == review.policy_revision and exception.release_digest == digest
                and exception.rule == rule.code and type(exception.expires) is int and now < exception.expires):
            expiry = min(expiry, exception.expires)
            continue
        reasons.append(rule.code)
    return Decision("held" if reasons else "eligible", tuple(reasons), digest,
                    review.policy_revision, review.actor, review.role, expiry, grant_revision)


def _reserve(directory: Path, action: Release, decision: Decision) -> int:
    """An incomplete reservation stays occupied across a restart or lost receipt."""
    verify_no_symlink_ancestors(directory)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    verify_no_symlink_ancestors(directory)
    identity = [action.project, action.route, action.operation]
    if action.destination:
        identity.extend([action.destination, action.account])
    key = json.dumps(identity).encode()
    record = directory / (hashlib.sha256(key).hexdigest() + ".attempt")
    fd = os.open(record, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        marker = (decision.digest + "\n").encode()
        if os.write(fd, marker) != len(marker):
            raise OSError("Incomplete reservation")
        os.fsync(fd)
        if os.name == "posix":
            parent = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
        return fd
    except BaseException:
        os.close(fd)
        raise


def dispatch(directory: Path, expected: Decision, reload: Callable[[], tuple[Release, Review] | Decision],
             deliver: Callable[[bytes], bool], exception: PersonalException | None = None) -> Decision:
    """One controlled handoff. A sender must confirm durable acceptance before returning True."""
    if type(expected) is not Decision or expected.status != "eligible":
        return Decision("held", ("REVIEW_REQUIRED",))
    try:
        snapshot = reload()
        if type(snapshot) is Decision:
            # A held reload stays held even if a time window opens during dispatch.
            return snapshot if snapshot.status == "held" else Decision("held", ("REVIEW_REQUIRED",))
        action, review = snapshot
        current = assess(action, review, int(time.time()), exception)
        if current.status != "eligible":
            return current
        if (current.digest, current.revision, current.actor, current.role, current.grant_revision) != (
            expected.digest, expected.revision, expected.actor, expected.role, expected.grant_revision
        ) or int(time.time()) >= expected.valid_until:
            return Decision("held", ("SELECTION_CHANGED",))
        body = action.envelope()
        if hashlib.sha256(body).hexdigest() != current.digest:
            return Decision("held", ("SELECTION_CHANGED",))
        fd = _reserve(directory, action, current)
    except FileExistsError:
        return Decision("held", ("ALREADY_RESERVED",))
    except Exception:
        return Decision("held", ("CHECK_UNAVAILABLE",))
    try:
        if int(time.time()) >= min(expected.valid_until, current.valid_until):
            return Decision("held", ("REVIEW_EXPIRED",))
        if deliver(body) is True and os.write(fd, b"accepted\n") == 9:
            os.fsync(fd)
            return Decision("accepted", digest=current.digest)
    except Exception:
        return Decision("uncertain", ("RECEIPT_UNAVAILABLE",), current.digest)
    finally:
        os.close(fd)
    return Decision("uncertain", ("RECEIPT_UNAVAILABLE",), current.digest)


def scope_reason(root: Path) -> str:
    """Honor an existing folder restriction before any whole-project evaluation."""
    from apps.autopilot.workspace_scope import load_saved_autopilot_settings
    settings = load_saved_autopilot_settings(root)
    if settings["configured"] and settings["watch_scope"] != "all_files":
        return "LIMITED_SCOPE" if settings["selected_folders"] else "NO_FOLDERS"
    return ""


def command_review(root: Path, command: str) -> dict:
    """Evaluate an explicit tool command locally, independently of text moderation."""
    from bootstrap.publish_command_detector import detect_publishing_command
    from bootstrap.publish_gate import evaluate_project_publish_readiness
    try:
        if type(command) is not str or not command.strip() or "\x00" in command or len(command) > 262144:
            raise ValueError("Invalid command")
        if not detect_publishing_command(command)[0]:
            return {"allowed": True, "status": "NOT_A_RELEASE", "blocking_reasons": []}
        result = evaluate_project_publish_readiness(root, command_line=command)
        if (type(result.get("allowed")) is not bool or result.get("is_publishing_command") is not True
                or type(result.get("blocking_reasons")) is not list or result["allowed"] == bool(result["blocking_reasons"])):
            raise ValueError("Missing gate result")
        return {**result, "status": "CHECKED" if result["allowed"] else "HELD"}
    except Exception:
        return {"allowed": False, "status": "HELD", "blocking_reasons": ["CHECK_UNAVAILABLE"]}

def screen_tool_command(root: Path, tool_name: str, text: str, outcome: dict) -> dict:
    """Content checks remain independent. A passing text scan cannot clear a release."""
    if tool_name.strip().casefold() not in {"bash", "shell", "terminal", "exec_command", "run_command", "powershell"}:
        return outcome
    verdict = command_review(root, text)
    return {**outcome, "allowed": outcome["allowed"] is True and verdict["allowed"],
            "publication": {"status": verdict["status"],
                            "reasons": [r.partition(":")[0] for r in verdict["blocking_reasons"]]}}


def review_project(root: Path, release: Release, review: Review, selected=None) -> Review:
    """Combine the existing project checks with the supplied destination rules."""
    from dataclasses import replace
    from bootstrap.publish_gate import evaluate_project_publish_readiness
    from bootstrap.media_provenance import Selection
    selection = None
    if selected is not None and release.destination and review.role == "solo_owner":
        selection = Selection.for_assets(release.destination, release.account,
                                         (selected.asset.digest,), (selected.evidence,))
    gate = evaluate_project_publish_readiness(root, destination=release.destination, media_selection=selection)
    required = Rule("PROJECT_GATE", "required", gate.get("allowed") is True and gate.get("blocking_reasons") == [])
    return replace(review, rules=(*review.rules, required)) if type(review.rules) is tuple and review.rules else review


@dataclass(frozen=True)
class Delivery:
    """One immutable export and its decision. Reload from trusted sources before sending."""
    release: Release
    review: Review
    decision: Decision
    substituted: bool
    draft_digest: str
    evidence_digest: str


def prepare_delivery(root: Path, draft: Release, primary, alternates: tuple,
                     policy: Callable[[Release], Review],
                     exception: PersonalException | None = None) -> Delivery:
    """Prepare the asset package and evaluate the exact outgoing variant.

    The draft content is the intended original. A newer edit must never be
    overwritten by an older proposal. Callers supply fresh, independently
    established evidence for the original and each alternate.
    """
    from dataclasses import replace
    from bootstrap.final_export import verify_final_export
    from bootstrap.release_assets import ReleasePreparationError, prepare_release
    from bootstrap.draft_attribution import check_draft
    from bootstrap.media_credits import CreditDraft

    if draft.content != primary.asset.data:
        raise ValueError("ORIGINAL_CHANGED")
    draft_digest = draft.fingerprint()
    package = prepare_release(primary, draft.route, alternates, account=draft.account,
                              destination=draft.destination or None)
    description = draft.description
    if draft.destination:
        text = package.selected.evidence.attribution
        credits = CreditDraft("prepared", (text,) if text else (), 0, ())
        description = check_draft(description, credits).corrected(description)
    release = replace(draft, content=package.data, description=description)
    selected = verify_final_export(draft, release, primary, alternates)
    if selected != package.selected or package.primary != primary:
        raise ReleasePreparationError("export_selection_changed")
    from bootstrap.creator_standards import apply
    review = apply(root, review_project(root, release, policy(release), selected), draft.description)
    expiry = selected.evidence.expires_at
    if expiry is not None:
        review = replace(review, valid_until=min(review.valid_until, int(expiry.timestamp())))
    return Delivery(release, review, assess(release, review, int(time.time()), exception),
                    selected != primary, draft_digest, selected.evidence.fingerprint())


def dispatch_delivery(root: Path, expected: Delivery, load_source: Callable,
                      policy: Callable[[Release], Review], deliver: Callable[[bytes], bool],
                      exception: PersonalException | None = None, *,
                      recheck: Callable[[Delivery], bool] | None = None,
                      handoff_policy: Callable[[Release], Review] | None = None) -> Decision:
    """Rebuild with current policy, rights and bytes before the responsible sender runs."""
    from bootstrap.final_export import verify_final_export

    def reload():
        draft, primary, alternates = load_source()
        if draft.fingerprint() != expected.draft_digest:
            raise ValueError("ORIGINAL_CHANGED")
        fresh = prepare_delivery(root, draft, primary, alternates, policy, exception)
        if (fresh.release != expected.release or fresh.substituted != expected.substituted
                or fresh.evidence_digest != expected.evidence_digest):
            raise ValueError("VARIANT_CHANGED")
        if fresh.decision.status != "eligible":
            return fresh.decision
        # The project scan can overlap an edit or a change in host access.
        draft, primary, alternates = load_source()
        if draft.fingerprint() != fresh.draft_digest:
            raise ValueError("ORIGINAL_CHANGED")
        selected = verify_final_export(draft, fresh.release, primary, alternates)
        if ((selected != primary) != fresh.substituted or selected.evidence.fingerprint() != fresh.evidence_digest):
            raise ValueError("VARIANT_CHANGED")
        latest = (policy if handoff_policy is None else handoff_policy)(fresh.release)
        from bootstrap.creator_standards import apply
        latest = apply(root, review_project(root, fresh.release, latest, selected), draft.description)
        decision = assess(fresh.release, latest, int(time.time()), exception)
        if (decision.status != "eligible" or decision.actor != fresh.decision.actor
                or decision.role != fresh.decision.role or decision.revision != fresh.decision.revision
                or decision.grant_revision != fresh.decision.grant_revision
                or decision.valid_until < fresh.decision.valid_until):
            raise ValueError("PERMISSION_CHANGED")
        if recheck is not None and recheck(fresh) is not True:
            raise ValueError("PERMISSION_CHANGED")
        return fresh.release, fresh.review

    return dispatch(root / ".nomos42_data" / "delivery", expected.decision, reload, deliver, exception)
