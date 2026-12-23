"""Starter US review questions. Topic cues cannot establish that a duty is met."""
from __future__ import annotations

from bootstrap.distribution_rules import PROMOTION
from bootstrap import jurisdiction_additions
from bootstrap.jurisdiction_topics import TOPICS as BASE_TOPICS, ReviewTopic

STATE_NAMES = dict(pair.split(" ", 1) for pair in (
    "AL Alabama", "AK Alaska", "AZ Arizona", "AR Arkansas", "CA California", "CO Colorado",
    "CT Connecticut", "DE Delaware", "DC District of Columbia", "FL Florida", "GA Georgia",
    "HI Hawaii", "ID Idaho", "IL Illinois", "IN Indiana", "IA Iowa", "KS Kansas", "KY Kentucky",
    "LA Louisiana", "ME Maine", "MD Maryland", "MA Massachusetts", "MI Michigan", "MN Minnesota",
    "MS Mississippi", "MO Missouri", "MT Montana", "NE Nebraska", "NV Nevada", "NH New Hampshire",
    "NJ New Jersey", "NM New Mexico", "NY New York", "NC North Carolina", "ND North Dakota",
    "OH Ohio", "OK Oklahoma", "OR Oregon", "PA Pennsylvania", "RI Rhode Island", "SC South Carolina",
    "SD South Dakota", "TN Tennessee", "TX Texas", "UT Utah", "VT Vermont", "VA Virginia",
    "WA Washington", "WV West Virginia", "WI Wisconsin", "WY Wyoming",
))

TOPICS = BASE_TOPICS + jurisdiction_additions.TOPICS
COVERED = frozenset(item.jurisdiction for item in TOPICS if item.jurisdiction != "US")
COVERED_STATES = COVERED - {"DC"}
DEFAULT_FACTS = {item.fact: None for item in TOPICS} | {PROMOTION: None}
_DRAFTS = {
    "endorsement": "I received [payment, product or other benefit] from [brand] for [specific work].",
    "california_notice": "Effective date [confirmed date]. We collect [collected categories] for [purposes]. Sharing details [shared categories and recipients, if any].",
    "colorado_opt_out": "When your browser sends [supported signal], we [verified response]. This choice applies to [scope].",
    "texas_notice": "We share [data categories, if any] with [categories of third parties, if any] for [verified purposes].",
    "virginia_notice": "To appeal our decision on your request, use [verified appeal process and contact method].",
    "delaware_contact": "Contact us about privacy through [verified contact address or online form].",
    "iowa_appeal": "To appeal a decision on your request, follow [verified Iowa appeal steps].",
    "minnesota_update": "We last updated this privacy notice on [verified last update date].",
    "utah_purposes": "We process [category of personal data] for [verified purposes for this category].",
    "kentucky_appeal": "To appeal our decision about a request, use [verified Kentucky appeal method].",
    "maryland_consent": "To withdraw your consent, [verified withdrawal steps].",
    "nebraska_categories": "We process [data categories, including any applicable sensitive data].",
    "tennessee_rights": "To submit a rights request, [request steps]. To appeal a denial, [appeal steps].",
    "montana_languages": "Read our privacy notice in [available languages and verified links].",
    "new_hampshire_requests": "To exercise your privacy rights without creating a new account, [verified request steps].",
    "rhode_island_disclosure": "We [describe any sales of personal data or processing for targeted advertising that applies].",
    "washington_health_link": "Consumer health data privacy policy [verified homepage link destination].",
    "connecticut_opt_out_link": "To opt out of [applicable data sales or targeted advertising], visit [verified opt-out link].",
    "florida_annual_notice": "We last updated this privacy notice on [verified publication date].",
    "indiana_sharing": "We share [verified data categories, if any] with [categories of third parties].",
    "new_jersey_changes": "Effective [verified date]. We notify you of material changes through [verified method].",
    "illinois_biometrics": "Our public biometric data policy describes [verified retention schedule] and [permanent destruction guidelines]. Read it at [public link].",
    "north_carolina_renewal": "This contract renews automatically [verified timing and renewal terms] unless you cancel [verified cancellation instructions].",
    "new_york_withdrawal": "To withdraw consent for [specific processing], [verified withdrawal steps].",
    "vermont_cancellation": "To cancel your automatically renewing contract online, [verified online cancellation steps].",
    "hawaii_trial": "You can cancel before your trial converts to a paid subscription on [confirmed date] by [verified cancellation steps].",
    "massachusetts_renewal": "After [initial terms], we charge [amount] every [billing interval] unless you cancel by [deadline] using [cancellation steps].",
    "maine_enrollment": "To opt in to automatic renewal at [verified price and interval], [affirmative signup step]. To cancel, [verified cancellation method].",
    "georgia_cancellation": "Cancel your subscription online using [tested cancellation link or prefilled email].",
    "idaho_reminder": "Unless you cancel, [goods or service] will renew on [renewal date] at [price]. To cancel at no cost, [verified cancellation steps].",
    "michigan_free_offer": "Get [item or service] free when [all conditions for receiving and keeping the offer].",
    "north_dakota_change": "On [effective date], [previous term] changes to [new term]. To cancel, [verified cancellation instructions].",
    "ohio_offer_terms": "Get [offer] from [start] through [end]. Applies to [eligible items or customers]. Excludes [material exclusions].",
    "pennsylvania_sponsorship": "[Product or service] is offered by [actual provider]. [Describe any sponsorship and its limits, or clarify independence.]",
    "wisconsin_future_price": "Today’s price is [current price]. The future price of [future price] starts on [confirmed date].",
    "west_virginia_quantity": "This offer is limited to [confirmed number of items or bookings] for [offer period].",
    "arizona_distribution": "You receive [item or service] via [delivery method] within [verified time frame], subject to [access conditions].",
    "kansas_proof": "[Evidence source] found [measured result] under [tested conditions and limits].",
    "louisiana_renewal": "This contract automatically renews [renewal interval and price]. To cancel, [verified instructions and timing].",
    "missouri_material_terms": "The purchase includes [items or access]. Additional costs and restrictions are [confirmed details].",
    "south_carolina_selection": "This offer is available to [verified eligible audience] during [offer period].",
    "wyoming_warranty": "Warranty terms for [product] are [verified coverage, duration, exclusions and service process].",
    "alaska_emblem": "The Made In Alaska emblem applies to [registered product or product line].",
    "alabama_remote_sales": "Alabama checkout review for [previous calendar year]. [Verified direct sales scope and registration decision].",
    "arkansas_cancellation": "Cancel online using [direct link, button location or prefilled email].",
    "mississippi_remote_sales": "Mississippi checkout review for [rolling twelve-month periods]. [Verified registration and collection settings].",
    "new_mexico_receipts": "New Mexico review for [previous calendar year]. [Verified sourcing, taxable categories and threshold assessment].",
    "nevada_tracking": "[Describe whether third parties may collect covered information across websites or online services over time.]",
    "oklahoma_origin": "[Product] is [verified production step] in [verified location].",
    "oregon_acknowledgment": "Your subscription [offer terms]. To cancel, [verified cancellation method and any trial deadline].",
    "south_dakota_savings": "Savings of [amount] compared with [documented reference price and basis] during [verified period].",
    **jurisdiction_additions.DRAFTS,
}


def _prior_schemas():
    legacy = {"endorsement", "california_notice", "colorado_opt_out"}
    five = legacy | {"texas_notice", "virginia_notice"}
    nine = five | {"delaware_contact", "iowa_appeal", "minnesota_update", "utah_purposes"}
    thirteen = nine | {"kentucky_appeal", "maryland_consent", "nebraska_categories", "tennessee_rights"}
    seventeen = thirteen | {"montana_languages", "new_hampshire_requests", "rhode_island_disclosure",
                            "washington_health_link"}
    twenty_one = seventeen | {"connecticut_opt_out_link", "florida_annual_notice", "indiana_sharing",
                               "new_jersey_changes"}
    twenty_five = twenty_one | {"illinois_biometrics", "north_carolina_renewal", "new_york_withdrawal",
                                "vermont_cancellation"}
    twenty_nine = twenty_five | {"hawaii_trial", "massachusetts_renewal", "maine_enrollment", PROMOTION}
    thirty_three = twenty_nine | {"georgia_cancellation", "idaho_reminder", "michigan_free_offer", "north_dakota_change"}
    thirty_seven = thirty_three | {"ohio_offer_terms", "pennsylvania_sponsorship", "wisconsin_future_price",
                                    "west_virginia_quantity"}
    forty_three = thirty_seven | {"arizona_distribution", "kansas_proof", "louisiana_renewal",
                                  "missouri_material_terms", "south_carolina_selection", "wyoming_warranty"}
    fifty_two = forty_three | {"alaska_emblem", "alabama_remote_sales", "arkansas_cancellation",
                               "mississippi_remote_sales", "new_mexico_receipts", "nevada_tracking",
                               "oklahoma_origin", "oregon_acknowledgment", "south_dakota_savings"}
    return tuple(map(frozenset, (legacy, five, nine, thirteen, seventeen, twenty_one, twenty_five,
                                 twenty_nine, thirty_three, thirty_seven, forty_three, fifty_two)))


_PRIOR_SCHEMAS = _prior_schemas()


def validate(states, facts, *, stored: bool = False) -> tuple[list[str], dict]:
    # Migrate only complete historical schemas. Browser submissions must use the current schema.
    if stored and type(facts) is dict and facts.keys() in _PRIOR_SCHEMAS:
        facts = DEFAULT_FACTS | facts
    if (type(states) is not list or len(states) > len(STATE_NAMES)
            or any(type(value) is not str or value not in STATE_NAMES for value in states)
            or len(set(states)) != len(states) or type(facts) is not dict or facts.keys() != DEFAULT_FACTS.keys()
            or any(value is not None and type(value) is not bool for value in facts.values())):
        raise ValueError("Invalid review selection")
    # A positive fact stays in scope even if a state checkbox was missed.
    selected = set(states)
    for topic in TOPICS:
        if topic.jurisdiction != "US" and facts[topic.fact] is True:
            selected.add(topic.jurisdiction)
    return sorted(selected), dict(facts)


def guidance(states: list[str], facts: dict, documents: list[dict]) -> list[dict]:
    selected, answers = validate(states, facts)
    privacy = [doc for doc in documents if doc["kind"] == "privacy" and not doc["provider"]
               and doc.get("event") != "removed"]
    result = []
    for topic in TOPICS:
        answer = answers[topic.fact]
        if topic.jurisdiction != "US" and topic.jurisdiction not in selected:
            continue
        if answer is False:
            continue
        text = topic.question if answer is None else topic.task
        if answer and topic.cue:
            matches = sum(topic.cue in doc["topics"] for doc in privacy)
            text += f" Local text matches in project privacy notices: {matches} of {len(privacy)}."
        result.append(dict(fact=topic.fact, title=topic.source_label, detail=text, source_url=topic.source_url,
                           draft=_DRAFTS[topic.fact] if answer else None,
                           source_label=topic.source_label, supporting_quote=topic.supporting_quote,
                           jurisdiction=topic.jurisdiction, applicability="unknown" if answer is None else "selected"))
    return result


_WEBSITE_CHECKS = {
    "california_notice": "CA_NOTICE_REVIEW",
    "colorado_opt_out": "CO_SIGNAL_REVIEW",
    "texas_notice": "TX_NOTICE_REVIEW",
    "virginia_notice": "VA_APPEAL_REVIEW",
    "delaware_contact": "DE_CONTACT_REVIEW",
    "iowa_appeal": "IA_APPEAL_REVIEW",
    "minnesota_update": "MN_UPDATE_REVIEW",
    "utah_purposes": "UT_PURPOSES_REVIEW",
    "kentucky_appeal": "KY_APPEAL_REVIEW",
    "maryland_consent": "MD_CONSENT_REVIEW",
    "nebraska_categories": "NE_CATEGORIES_REVIEW",
    "tennessee_rights": "TN_RIGHTS_REVIEW",
    "montana_languages": "MT_LANGUAGES_REVIEW",
    "new_hampshire_requests": "NH_REQUESTS_REVIEW",
    "rhode_island_disclosure": "RI_DISCLOSURE_REVIEW",
    "washington_health_link": "WA_HEALTH_LINK_REVIEW",
    "connecticut_opt_out_link": "CT_OPT_OUT_LINK_REVIEW",
    "florida_annual_notice": "FL_ANNUAL_NOTICE_REVIEW",
    "indiana_sharing": "IN_SHARING_REVIEW",
    "new_jersey_changes": "NJ_CHANGES_REVIEW",
    "illinois_biometrics": "IL_BIOMETRICS_REVIEW",
    "north_carolina_renewal": "NC_RENEWAL_REVIEW",
    "new_york_withdrawal": "NY_WITHDRAWAL_REVIEW",
    "vermont_cancellation": "VT_CANCELLATION_REVIEW",
    "hawaii_trial": "HI_TRIAL_REVIEW",
    "massachusetts_renewal": "MA_RECURRING_FEE_REVIEW",
    "maine_enrollment": "ME_RENEWAL_CONSENT_REVIEW",
    "georgia_cancellation": "GA_CANCELLATION_REVIEW",
    "idaho_reminder": "ID_RENEWAL_REMINDER_REVIEW",
    "michigan_free_offer": "MI_FREE_OFFER_REVIEW",
    "north_dakota_change": "ND_RENEWAL_CHANGE_REVIEW",
    "ohio_offer_terms": "OH_OFFER_TERMS_REVIEW",
    "pennsylvania_sponsorship": "PA_SPONSORSHIP_REVIEW",
    "wisconsin_future_price": "WI_FUTURE_PRICE_REVIEW",
    "west_virginia_quantity": "WV_QUANTITY_REVIEW",
    "arizona_distribution": "AZ_DISTRIBUTION_REVIEW",
    "kansas_proof": "KS_PROOF_REVIEW",
    "louisiana_renewal": "LA_RENEWAL_REVIEW",
    "missouri_material_terms": "MO_MATERIAL_TERMS_REVIEW",
    "south_carolina_selection": "SC_SELECTION_REVIEW",
    "wyoming_warranty": "WY_WARRANTY_REVIEW",
    "alaska_emblem": "AK_EMBLEM_REVIEW",
    "alabama_remote_sales": "AL_REMOTE_SALES_REVIEW",
    "arkansas_cancellation": "AR_CANCELLATION_REVIEW",
    "mississippi_remote_sales": "MS_REMOTE_SALES_REVIEW",
    "new_mexico_receipts": "NM_RECEIPTS_REVIEW",
    "nevada_tracking": "NV_TRACKING_REVIEW",
    "oklahoma_origin": "OK_ORIGIN_REVIEW",
    "oregon_acknowledgment": "OR_ACKNOWLEDGMENT_REVIEW",
    "south_dakota_savings": "SD_SAVINGS_REVIEW",
    **jurisdiction_additions.WEBSITE_CHECKS,
}


def required_checks(states: list[str], facts: dict, route: str) -> tuple[str, ...]:
    """Confirmed facts require trusted release-specific evidence, never keyword matches."""
    _, answers = validate(states, facts)
    checks = []
    if answers["endorsement"] is True:
        checks.append("ENDORSEMENT_PLACEMENT")
    if route == "website":
        checks.extend(code for field, code in _WEBSITE_CHECKS.items() if answers[field] is True)
    return tuple(checks)
