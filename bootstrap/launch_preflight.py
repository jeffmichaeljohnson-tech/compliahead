"""Independent reviews of connected destinations for one creator launch."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from bootstrap.connected_release import ConnectedRelease, Source
from bootstrap.release_assets import ReleasePreparationError
from bootstrap.release_decision import Decision, Delivery, PersonalException


@dataclass(frozen=True)
class DestinationPlan:
    destination: str
    account: str
    source: Source
    exception: PersonalException | None = None


@dataclass(frozen=True)
class Outcome:
    destination: str
    account: str
    decision: Decision
    delivery: Delivery | None = None


def _bound(plan):
    def read():
        outgoing, primary, alternatives = plan.source()
        if (outgoing.destination, outgoing.account) != (plan.destination, plan.account):
            raise ValueError("Destination changed")
        return outgoing, primary, alternatives
    return read


def _index(plans):
    if type(plans) is not tuple or not 1 <= len(plans) <= 32:
        raise ValueError("Choose up to 32 destinations")
    result = {}
    for plan in plans:
        if type(plan) is not DestinationPlan or not callable(plan.source):
            raise ValueError("Invalid destination")
        key = plan.destination, plan.account
        if key in result or not all(type(v) is str and v.strip() for v in key):
            raise ValueError("Choose distinct destinations")
        result[key] = plan
    return result


def preflight(host: ConnectedRelease, plans: tuple[DestinationPlan, ...]) -> tuple[Outcome, ...]:
    """Prepare independent previews. No sender is available at this step."""
    results = []
    for key, plan in _index(plans).items():
        try:
            delivery = host.prepare(_bound(plan), plan.exception)
            results.append(Outcome(*key, delivery.decision, delivery))
        except ReleasePreparationError as error:
            results.append(Outcome(*key, Decision("held", error.reasons)))
        except Exception:
            results.append(Outcome(*key, Decision("held", ("CHECK_UNAVAILABLE",))))
    return tuple(results)


def deliver_selected(host: ConnectedRelease, plans: tuple[DestinationPlan, ...], reviewed: tuple[Outcome, ...],
                     senders: dict[tuple[str, str], Callable[[bytes], bool]]) -> tuple[Outcome, ...]:
    """The host supplies a sender only for each explicitly authorized destination."""
    choices = _index(plans)
    reviewed = tuple(reviewed)
    senders = dict(senders)
    keys = [(row.destination, row.account) for row in reviewed]
    if (len(set(keys)) != len(keys) or set(keys) != set(choices) or not senders.keys() <= set(choices)
            or not all(callable(sender) for sender in senders.values())):
        raise ValueError("Reload destination choices")
    results = []
    for key, row in zip(keys, reviewed):
        delivery = row.delivery
        if key not in senders:
            results.append(Outcome(*key, Decision("held", ("NOT_SELECTED",))))
            continue
        if delivery is None or row.decision.status != "eligible":
            results.append(Outcome(*key, row.decision if row.decision.status == "held"
                                   else Decision("held", ("REVIEW_REQUIRED",))))
            continue
        if (delivery.release.destination, delivery.release.account) != key or row.decision != delivery.decision:
            results.append(Outcome(*key, Decision("held", ("SELECTION_CHANGED",))))
            continue
        plan = choices[key]
        decision = host.dispatch(delivery, _bound(plan), senders[key], plan.exception)
        results.append(Outcome(*key, decision))
    return tuple(results)
