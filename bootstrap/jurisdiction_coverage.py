"""Check installed review-question wiring and report saved regional observations.

A local citation, a matching edition and a creator's answer are distinct
observations. None verifies current law or substitutes for a release check.
"""
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit

from bootstrap import jurisdiction_rules as rules, monitor_settings
from bootstrap import policy_review, regulatory_updates as editions
from bootstrap.policy_monitor import StaleReview


def _index(areas=None):
    """Exercise the same route-specific question mapping used by release_context."""
    catalog = defaultdict(list)
    facts, codes = set(), set()
    for topic in rules.TOPICS:
        area = topic.jurisdiction
        if areas is not None and area not in areas:
            continue
        if (area != "US" and area not in rules.STATE_NAMES or topic.fact in facts
                or topic.fact not in rules.DEFAULT_FACTS):
            raise ValueError("Invalid question mapping")
        facts.add(topic.fact)
        citation = urlsplit(topic.source_url)
        if (citation.scheme != "https" or not citation.hostname or citation.username is not None
                or any(ch.isspace() or not ch.isprintable() for ch in topic.source_url)
                or not all(x.strip() for x in (topic.question, topic.task, topic.source_label,
                                               topic.supporting_quote, rules._DRAFTS[topic.fact]))):
            raise ValueError("Incomplete question metadata")
        answers = dict(rules.DEFAULT_FACTS, **{topic.fact: True})
        web = rules.required_checks([], answers, "website")
        video = rules.required_checks([], answers, "video")
        if (len(web) != 1 or not web[0] or web[0] in codes
                or video != (web if area == "US" else ())):
            raise ValueError("Incomplete destination checks")
        codes.add(web[0])
        catalog[area].append((topic, web[0]))
    return catalog


def validate_for_release(state, destination):
    """Only the installed questions relevant to this selection can affect this handoff."""
    try:
        areas = {area for area in ["US", *state["states"]] if editions.applies(area, destination)}
        if _index(areas).keys() != areas:
            raise ValueError("Missing review questions")
    except (TypeError, AttributeError, ValueError, LookupError, RecursionError, OverflowError) as error:
        raise StaleReview("CHECK_GUIDANCE_VERSION") from error


def _summarize(root, status, state, links, catalog):
    from bootstrap.creator_connections import ROUTES
    active = status == "observed"
    selected = set(state["states"]) | {"US"} if active else set()
    facts = state["facts"] if active else rules.DEFAULT_FACTS
    updates = Counter(row["jurisdiction"] for row in editions.changes(state)) if active else Counter()
    linked = defaultdict(Counter)
    for entry in links:
        if entry["kind"] == "regulation":
            linked[entry["target"]][entry["event"]] += 1
    if not (updates.keys() | linked.keys()) <= (rules.STATE_NAMES.keys() | {"US"}):
        raise ValueError("Unexpected review region")

    rows, holds, required = [], defaultdict(set), defaultdict(set)
    for area, name in {"US": "United States", **rules.STATE_NAMES}.items():
        incoming = linked[area]
        selected_here = area in selected
        topics = catalog.get(area, [])
        tasks = []
        unanswered = 0
        answered_no = 0
        for topic, code in topics:
            if not selected_here:
                continue
            answer = facts[topic.fact]
            if answer is False:
                answered_no += 1
                continue
            if answer is None:
                unanswered += 1
            tasks.append(dict(label=topic.source_label, url=topic.source_url,
                              action=topic.task if answer else topic.question,
                              check=code if answer else None))

        reasons = []
        if incoming["unavailable"]:
            reasons.append("CHECK_SOURCE_UNAVAILABLE")
        if incoming["new"] or incoming["changed"]:
            reasons.append("CHECK_SOURCE_VERSION")
        if updates[area] or (selected_here and not topics):
            reasons.append("CHECK_GUIDANCE_VERSION")
        for provider, route in ROUTES.items():
            if route in ("website", "video") and editions.applies(area, provider):
                if reasons:
                    holds[provider].update(reasons)
                for task in tasks:
                    if task["check"]:
                        required[provider].add(task["check"])
        rows.append(dict(id=area, label=name, selected=selected_here, questions=len(topics),
                         supported=bool(topics), unanswered=unanswered, declined=answered_no,
                         required=len(tasks)-unanswered, tasks=tasks, changes=updates[area],
                         linked=sum(incoming.values()), unavailable=incoming["unavailable"],
                         changed=incoming["new"] + incoming["changed"], reasons=reasons))
    rows.sort(key=lambda r: (not r["reasons"], not r["selected"], r["id"] != "US", r["label"]))

    federal = monitor_settings.load(root)["federal"]
    feed = dict(status=monitor_settings.displayed_status(federal), new_rules=len(federal["new"]),
                checked_at=federal["checked_at"], gap=federal["gap"])
    summary = dict(states=sum(r["supported"] for r in rows if r["id"] not in ("US", "DC")),
                   district=bool(catalog.get("DC")), federal=bool(catalog.get("US")),
                   questions=sum(r["questions"] for r in rows), selected=len(selected),
                   unanswered=sum(r["unanswered"] for r in rows), required=sum(r["required"] for r in rows),
                   updates=sum(updates.values()), affected=len(holds),
                   unsupported=sum(not r["supported"] for r in rows))
    if holds:
        status = "review"
    elif active and summary["unanswered"]:
        status = "questions"
    version = editions.versions(list(rules.STATE_NAMES))
    edition = policy_review._hash(version)
    binding = [state["revision"] if state else None, status, edition, feed, rows]
    return dict(status=status, summary=summary, rows=rows, federal=feed, edition=edition,
                holds={k: sorted(v) for k, v in holds.items()}, checks={k: sorted(v) for k, v in required.items()},
                revision=policy_review._hash(binding))


def _unavailable(holds):
    return dict(status="unavailable", summary={}, rows=[], federal={}, edition=None, checks={},
                holds=holds, revision=policy_review._hash(["unavailable", holds]))


def snapshot(root: Path) -> dict:
    from bootstrap.creator_connections import ROUTES
    from bootstrap.policy_obligations import observations
    destinations = [k for k, route in ROUTES.items() if route in ("website", "video")]
    try:
        status, state, _, links = observations(root)
        try:
            catalog = _index()
        except (TypeError, AttributeError, ValueError, LookupError):
            # An invalid question in a different region cannot block an unrelated output.
            holds = {}
            if status == "observed":
                for provider in destinations:
                    try:
                        validate_for_release(state, provider)
                    except StaleReview:
                        holds[provider] = ["CHECK_GUIDANCE_VERSION"]
            return _unavailable(holds)
        return _summarize(root, status, state, links, catalog)
    except (OSError, TypeError, AttributeError, ValueError, LookupError, RecursionError, OverflowError):
        return _unavailable({k: ["CHECK_POLICY_UNAVAILABLE"] for k in destinations})
