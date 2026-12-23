"""Local catalog upgrades, route separation, and migration from a previous profile."""
from dataclasses import replace
from itertools import product
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot.os_service import persist_autopilot_state
from bootstrap import jurisdiction_rules as catalog
from bootstrap import jurisdiction_additions as additions
from bootstrap import regulatory_updates as rules
from bootstrap.policy_monitor import PolicyMonitor, StaleReview
from bootstrap.policy_review import release_context, review_reason, snapshot, update


PHASE_NINE = {
    "montana_languages": ("MT", "MT_LANGUAGES_REVIEW"),
    "new_hampshire_requests": ("NH", "NH_REQUESTS_REVIEW"),
    "rhode_island_disclosure": ("RI", "RI_DISCLOSURE_REVIEW"),
    "washington_health_link": ("WA", "WA_HEALTH_LINK_REVIEW"),
}
PHASE_TEN = {
    "connecticut_opt_out_link": ("CT", "CT_OPT_OUT_LINK_REVIEW"),
    "florida_annual_notice": ("FL", "FL_ANNUAL_NOTICE_REVIEW"),
    "indiana_sharing": ("IN", "IN_SHARING_REVIEW"),
    "new_jersey_changes": ("NJ", "NJ_CHANGES_REVIEW"),
}
PHASE_ELEVEN = {
    "illinois_biometrics": ("IL", "IL_BIOMETRICS_REVIEW"),
    "north_carolina_renewal": ("NC", "NC_RENEWAL_REVIEW"),
    "new_york_withdrawal": ("NY", "NY_WITHDRAWAL_REVIEW"),
    "vermont_cancellation": ("VT", "VT_CANCELLATION_REVIEW"),
}
PHASE_TWELVE = {
    "hawaii_trial": ("HI", "HI_TRIAL_REVIEW"),
    "massachusetts_renewal": ("MA", "MA_RECURRING_FEE_REVIEW"),
    "maine_enrollment": ("ME", "ME_RENEWAL_CONSENT_REVIEW"),
}
PHASE_THIRTEEN = {
    "georgia_cancellation": ("GA", "GA_CANCELLATION_REVIEW"),
    "idaho_reminder": ("ID", "ID_RENEWAL_REMINDER_REVIEW"),
    "michigan_free_offer": ("MI", "MI_FREE_OFFER_REVIEW"),
    "north_dakota_change": ("ND", "ND_RENEWAL_CHANGE_REVIEW"),
}
PHASE_FOURTEEN = {
    "ohio_offer_terms": ("OH", "OH_OFFER_TERMS_REVIEW"),
    "pennsylvania_sponsorship": ("PA", "PA_SPONSORSHIP_REVIEW"),
    "wisconsin_future_price": ("WI", "WI_FUTURE_PRICE_REVIEW"),
    "west_virginia_quantity": ("WV", "WV_QUANTITY_REVIEW"),
}
PHASE_FIFTEEN = {
    "arizona_distribution": ("AZ", "AZ_DISTRIBUTION_REVIEW"),
    "kansas_proof": ("KS", "KS_PROOF_REVIEW"),
    "louisiana_renewal": ("LA", "LA_RENEWAL_REVIEW"),
    "missouri_material_terms": ("MO", "MO_MATERIAL_TERMS_REVIEW"),
    "south_carolina_selection": ("SC", "SC_SELECTION_REVIEW"),
    "wyoming_warranty": ("WY", "WY_WARRANTY_REVIEW"),
}
PHASE_SIXTEEN = {
    "alaska_emblem": ("AK", "AK_EMBLEM_REVIEW"),
    "alabama_remote_sales": ("AL", "AL_REMOTE_SALES_REVIEW"),
    "arkansas_cancellation": ("AR", "AR_CANCELLATION_REVIEW"),
    "mississippi_remote_sales": ("MS", "MS_REMOTE_SALES_REVIEW"),
    "new_mexico_receipts": ("NM", "NM_RECEIPTS_REVIEW"),
    "nevada_tracking": ("NV", "NV_TRACKING_REVIEW"),
    "oklahoma_origin": ("OK", "OK_ORIGIN_REVIEW"),
    "oregon_acknowledgment": ("OR", "OR_ACKNOWLEDGMENT_REVIEW"),
    "south_dakota_savings": ("SD", "SD_SAVINGS_REVIEW"),
}
GROUPS = (PHASE_NINE, PHASE_TEN, PHASE_ELEVEN, PHASE_TWELVE, PHASE_THIRTEEN,
          PHASE_FOURTEEN, PHASE_FIFTEEN, PHASE_SIXTEEN)
ADDED = {key: value for group in GROUPS for key, value in group.items()}
MULTI = {t.fact: t.jurisdiction for t in additions.TOPICS}
NEW_FACTS = set().union(*GROUPS[3:]) | {"youtube_paid_promotion"} | MULTI.keys()


def new_topics(group):
    codes = [code for code, _ in group.values()]
    return sorted((code, "new") for code in codes + [c for c in MULTI.values() if c in codes])


class UpdateTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        persist_autopilot_state(self.root, {"watch_scope": "all_files"})
        self.initial = update(self.root, dict(action="save", revision=None, states=["TX", "VA"],
                                              facts=dict(catalog.DEFAULT_FACTS, texas_notice=True)))
        self.version = lambda region, text: patch.object(catalog, "TOPICS", tuple(
            replace(t, task=text) if t.jurisdiction == region else t for t in catalog.TOPICS))

    def reason(self, destination):
        return review_reason(self.root, {"policy_documents": []}, destination)

    def test_changed_rule_binds_review_and_never_silently_clears(self):
        before = release_context(self.root, "website", "website")
        video = release_context(self.root, "youtube_studio", "video")
        self.assertEqual(before[1], ("TX_NOTICE_REVIEW",))
        with self.version("TX", "New local edition"):
            self.assertEqual(self.reason("website"), "CHECK_GUIDANCE_VERSION")
            self.assertFalse(self.reason("youtube_studio"))
            self.assertEqual(release_context(self.root, "youtube_studio", "video", handoff=True), video)
            with self.assertRaises(StaleReview):
                release_context(self.root, "website", "website", handoff=True)
            pending = update(self.root, dict(action="scan", revision=self.initial["revision"]))
            self.assertEqual(pending["updates"][0]["status"], "changed")
            self.assertEqual(pending["updates"][0]["jurisdiction"], "TX")
            ack = dict(action="acknowledge", review_id=pending["review_id"])
            with self.version("TX", "Later local edition"), self.assertRaises(StaleReview):
                update(self.root, ack)
            reviewed = update(self.root, ack)
            self.assertEqual(reviewed["updates"], [])
            self.assertFalse(self.reason("website"))
            self.assertNotEqual(before, release_context(self.root, "website", "website", handoff=True))
        self.assertEqual(self.reason("website"), "CHECK_GUIDANCE_VERSION")

    def test_removal_new_topic_and_out_of_region_changes(self):
        with self.version("CO", "Out of scope"):
            self.assertFalse(snapshot(self.root)["updates"])
        with self.version("US", "Updated general guidance"):
            self.assertEqual(self.reason("youtube_studio"), "CHECK_GUIDANCE_VERSION")
        state = PolicyMonitor(self.root).read()
        old = state["rules"].copy()
        del old["VA.virginia_notice"]
        old["TX.retired"] = "a"*64
        changes = rules.changes(dict(state, rules=old))
        self.assertEqual([(item["jurisdiction"], item["status"]) for item in changes],
                         [("TX", "removed"), ("VA", "new")])
        for value in (None, [], {"TX": "a"*64}, {"TX.notice": "xyz"}):
            with self.assertRaises(ValueError):
                rules.validate_versions(value)

    def test_legacy_profile_only_migrates_persisted_facts(self):
        monitor = PolicyMonitor(self.root)
        state = monitor.read()
        del state["rules"], state["sources"]
        old = dict(endorsement=True, california_notice=False, colorado_opt_out=None)
        state["facts"] = old
        stored = monitor.write(state, state["revision"])
        view = snapshot(self.root)
        self.assertIsNone(view["facts"]["texas_notice"])
        self.assertIsNone(view["facts"]["virginia_notice"])
        self.assertEqual([d["jurisdiction"] for d in view["drafts"]], ["US"])
        self.assertEqual(monitor.read(), stored)
        with self.assertRaises(ValueError):
            update(self.root, dict(action="save", states=[], revision=view["revision"], facts=old))
        update(self.root, dict(action="scan", revision=view["revision"]))
        self.assertEqual(monitor.read()["facts"], view["facts"])
        self.assertEqual(monitor.read()["rules"], rules.versions(["TX", "VA"]))

    def test_migrate_five_answer_profiles_preserving_unknowns(self):
        prior = dict(endorsement=None, california_notice=None, colorado_opt_out=False,
                     texas_notice=True, virginia_notice=None)
        selected, facts = catalog.validate(["DE"], prior, stored=True)
        self.assertEqual(selected, ["DE", "TX"])
        self.assertEqual(facts, catalog.DEFAULT_FACTS | prior)
        self.assertIsNone(facts["delaware_contact"])
        with self.assertRaises(ValueError):
            catalog.validate([], prior)
        with self.assertRaises(ValueError):
            catalog.validate([], dict(prior, iowa_appeal=False), stored=True)

    def test_migrate_nine_answer_profile_preserves_new_unknowns(self):
        new = {"kentucky_appeal", "maryland_consent", "nebraska_categories", "tennessee_rights"} | ADDED.keys() | NEW_FACTS
        old = {key: key == "delaware_contact" for key in catalog.DEFAULT_FACTS if key not in new}
        selected, facts = catalog.validate(["MD"], old, stored=True)
        self.assertEqual(selected, ["DE", "MD"])
        self.assertEqual(facts, catalog.DEFAULT_FACTS | old)
        with self.assertRaises(ValueError):
            catalog.validate([], old)
        with self.assertRaises(ValueError):
            catalog.validate([], dict(old, kentucky_appeal=False), stored=True)

    def test_stored_thirteen_answers_get_new_questions_without_assuming_coverage(self):
        monitor = PolicyMonitor(self.root)
        state = monitor.read()
        state["states"] = sorted(state["states"] + [code for code, _ in ADDED.values()])
        old = {k: v for k, v in state["facts"].items() if k not in ADDED and k not in NEW_FACTS}
        old["virginia_notice"] = False
        self.assertEqual(len(old), 13)
        state["facts"] = old
        stored = monitor.write(state, state["revision"])
        pending = snapshot(self.root)
        self.assertEqual(pending["facts"], catalog.DEFAULT_FACTS | old)
        self.assertEqual(monitor.read(), stored)
        self.assertEqual([item["jurisdiction"] for item in pending["drafts"]], ["TX"])
        self.assertEqual([(item["jurisdiction"], item["status"]) for item in pending["updates"]],
                         new_topics(ADDED))
        self.assertEqual(self.reason("website"), "CHECK_GUIDANCE_VERSION")
        self.assertFalse(self.reason("youtube_studio"))
        with self.assertRaises(ValueError):
            update(self.root, dict(action="save", states=[], revision=pending["revision"], facts=old))
        with self.assertRaises(ValueError):
            catalog.validate([], dict(old, montana_languages=None), stored=True)
        reviewed = update(self.root, dict(action="acknowledge", review_id=pending["review_id"]))
        self.assertEqual(reviewed["updates"], [])
        self.assertEqual(monitor.read()["facts"], pending["facts"])
        self.assertEqual(release_context(self.root, "website", "website")[1], ("TX_NOTICE_REVIEW",))

    def test_migrate_seventeen_answers_keeps_known_and_unknown_separate(self):
        monitor = PolicyMonitor(self.root)
        state = monitor.read()
        old = {k: v for k, v in state["facts"].items() if k not in PHASE_TEN.keys() | PHASE_ELEVEN.keys() | NEW_FACTS}
        old.update(washington_health_link=True, montana_languages=False)
        self.assertEqual(len(old), 17)
        state["states"] = ["MT", "TX", "VA", "WA"]
        state["rules"] = rules.versions(state["states"])
        state["states"] = sorted(state["states"] + [code for code, _ in PHASE_TEN.values()])
        state["facts"] = old
        saved = monitor.write(state, state["revision"])
        view = snapshot(self.root)
        self.assertEqual(monitor.read(), saved)
        self.assertEqual(view["facts"], catalog.DEFAULT_FACTS | old)
        self.assertEqual([(item["jurisdiction"], item["status"]) for item in view["updates"]],
                         new_topics(PHASE_TEN))
        self.assertEqual([d["jurisdiction"] for d in view["drafts"]], ["TX", "WA"])
        self.assertEqual(self.reason("website"), "CHECK_GUIDANCE_VERSION")
        self.assertFalse(self.reason("youtube_studio"))
        with self.assertRaises(ValueError):
            update(self.root, dict(action="save", states=[], revision=view["revision"], facts=old))
        with self.assertRaises(ValueError):
            catalog.validate([], dict(old, indiana_sharing=None), stored=True)
        reviewed = update(self.root, dict(action="acknowledge", review_id=view["review_id"]))
        self.assertFalse(reviewed["updates"])
        self.assertEqual(monitor.read()["facts"], view["facts"])
        self.assertEqual(release_context(self.root, "website", "website")[1], ("TX_NOTICE_REVIEW", "WA_HEALTH_LINK_REVIEW"))

    def test_twenty_one_answers_only_migrate_from_storage_and_keep_new_topics_pending(self):
        monitor = PolicyMonitor(self.root)
        state = monitor.read()
        old = {k: v for k, v in state["facts"].items() if k not in PHASE_ELEVEN.keys() | NEW_FACTS}
        old.update(indiana_sharing=True, new_jersey_changes=False)
        self.assertEqual(len(old), 21)
        state["facts"] = old
        state["states"] = ["IN", "NJ", "TX", "VA"]
        state["rules"] = rules.versions(state["states"])
        state["states"] = sorted(state["states"] + [code for code, _ in PHASE_ELEVEN.values()])
        saved = monitor.write(state, state["revision"])
        view = snapshot(self.root)
        self.assertEqual(monitor.read(), saved)
        self.assertEqual(view["facts"], catalog.DEFAULT_FACTS | old)
        self.assertEqual([(item["jurisdiction"], item["status"]) for item in view["updates"]],
                         new_topics(PHASE_ELEVEN))
        self.assertEqual([d["jurisdiction"] for d in view["drafts"]], ["TX", "IN"])
        self.assertEqual(self.reason("website"), "CHECK_GUIDANCE_VERSION")
        self.assertFalse(self.reason("youtube_studio"))
        self.assertFalse(self.reason("tiktok_direct_post"))
        with self.assertRaises(ValueError):
            update(self.root, dict(action="save", states=[], revision=view["revision"], facts=old))
        for extra in PHASE_ELEVEN:
            with self.assertRaises(ValueError):
                catalog.validate([], old | {extra: None}, stored=True)
        reviewed = update(self.root, dict(action="acknowledge", review_id=view["review_id"]))
        self.assertFalse(reviewed["updates"])
        self.assertEqual(monitor.read()["facts"], view["facts"])
        self.assertEqual(release_context(self.root, "website", "website")[1],
                         ("TX_NOTICE_REVIEW", "IN_SHARING_REVIEW"))

    def test_migrate_twenty_five_answers_only_from_complete_saved_profiles(self):
        monitor = PolicyMonitor(self.root)
        state = monitor.read()
        old = {k: v for k, v in state["facts"].items() if k not in NEW_FACTS}
        self.assertEqual(len(old), 25)
        old.update(illinois_biometrics=True, vermont_cancellation=False)
        state["facts"] = old
        state["states"] = ["IL", "TX", "VA", "VT"]
        state["rules"] = rules.versions(state["states"])
        state["states"] = sorted(state["states"] + ["HI", "MA", "ME"])
        saved = monitor.write(state, state["revision"])
        view = snapshot(self.root)
        self.assertEqual(monitor.read(), saved)
        self.assertEqual(view["facts"], catalog.DEFAULT_FACTS | old)
        self.assertEqual([(item["jurisdiction"], item["status"]) for item in view["updates"]],
                         [("HI", "new"), ("MA", "new"), ("ME", "new")])
        self.assertEqual(self.reason("website"), "CHECK_GUIDANCE_VERSION")
        self.assertFalse(self.reason("youtube_studio"))
        self.assertEqual(release_context(self.root, "youtube_studio", "video", handoff=True)[1], ())
        with self.assertRaises(ValueError):
            update(self.root, dict(action="save", states=[], revision=view["revision"], facts=old))
        for extra in NEW_FACTS:
            with self.assertRaises(ValueError):
                catalog.validate([], old | {extra: None}, stored=True)
        reviewed = update(self.root, dict(action="acknowledge", review_id=view["review_id"]))
        self.assertFalse(reviewed["updates"])
        self.assertEqual(monitor.read()["facts"], view["facts"])
        self.assertEqual(release_context(self.root, "website", "website")[1],
                         ("TX_NOTICE_REVIEW", "IL_BIOMETRICS_REVIEW"))

    def test_migrate_twenty_nine_answers_preserves_video_selection(self):
        monitor = PolicyMonitor(self.root)
        state = monitor.read()
        missing = set().union(*GROUPS[4:]) | MULTI.keys()
        old = {k: v for k, v in state["facts"].items() if k not in missing}
        self.assertEqual(len(old), 29)
        old.update(youtube_paid_promotion=True, hawaii_trial=False)
        state["facts"] = old
        state["states"] = ["HI", "TX", "VA"]
        state["rules"] = rules.versions(state["states"])
        codes = [code for code, _ in PHASE_THIRTEEN.values()]
        state["states"] = sorted(state["states"] + codes)
        saved = monitor.write(state, state["revision"])
        view = snapshot(self.root)
        self.assertEqual(monitor.read(), saved)
        self.assertEqual(view["facts"], catalog.DEFAULT_FACTS | old)
        self.assertEqual([(item["jurisdiction"], item["status"]) for item in view["updates"]],
                         [(code, "new") for code in codes])
        self.assertEqual(self.reason("website"), "CHECK_GUIDANCE_VERSION")
        for provider in ("youtube_studio", "tiktok_direct_post", "facebook", "linkedin"):
            self.assertFalse(self.reason(provider))
            expected = ("YOUTUBE_PAID_PROMOTION",) if provider == "youtube_studio" else ()
            self.assertEqual(release_context(self.root, provider, "video", handoff=True)[1], expected)
        with self.assertRaises(ValueError):
            catalog.validate([], old)
        for extra in PHASE_THIRTEEN:
            with self.assertRaises(ValueError):
                catalog.validate([], old | {extra: None}, stored=True)
        reviewed = update(self.root, dict(action="acknowledge", review_id=view["review_id"]))
        self.assertFalse(reviewed["updates"])
        self.assertEqual(monitor.read()["facts"], view["facts"])
        self.assertEqual(release_context(self.root, "website", "website")[1], ("TX_NOTICE_REVIEW",))

    def test_migrate_thirty_three_answers_and_prepare_only_selected_offer_drafts(self):
        self.check_offer_upgrade(33, PHASE_FOURTEEN, set().union(*GROUPS[5:]))

    def test_migrate_thirty_seven_answers_and_prepare_only_selected_offer_drafts(self):
        self.check_offer_upgrade(37, PHASE_FIFTEEN, set().union(*GROUPS[6:]))

    def test_migrate_forty_three_answers_and_prepare_only_selected_state_drafts(self):
        self.check_offer_upgrade(43, PHASE_SIXTEEN, set().union(*GROUPS[7:]))

    def check_offer_upgrade(self, size, added, missing):
        monitor = PolicyMonitor(self.root)
        state = monitor.read()
        missing = missing | MULTI.keys()
        old = {k: v for k, v in state["facts"].items() if k not in missing}
        self.assertEqual(len(old), size)
        old.update(youtube_paid_promotion=True, georgia_cancellation=True, michigan_free_offer=False)
        state["facts"] = old
        state["states"] = ["GA", "MI", "TX", "VA"]
        state["rules"] = rules.versions(state["states"])
        codes = [code for code, _ in added.values()]
        state["states"] = sorted(state["states"] + codes)
        saved = monitor.write(state, state["revision"])
        view = snapshot(self.root)
        self.assertEqual(monitor.read(), saved)
        self.assertEqual(view["facts"], catalog.DEFAULT_FACTS | old)
        self.assertEqual([(item["jurisdiction"], item["status"]) for item in view["updates"]],
                         [(code, "new") for code in codes])
        self.assertEqual([d["jurisdiction"] for d in view["drafts"]], ["TX", "GA"])
        self.assertEqual(self.reason("website"), "CHECK_GUIDANCE_VERSION")
        videos = ("youtube_studio", "tiktok_direct_post", "facebook", "linkedin", "threads", "pinterest")
        for provider in videos:
            self.assertFalse(self.reason(provider))
        with self.assertRaises(ValueError):
            catalog.validate([], old)
        for key in added:
            with self.assertRaises(ValueError):
                catalog.validate([], old | {key: None}, stored=True)
        reviewed = update(self.root, dict(action="acknowledge", review_id=view["review_id"]))
        self.assertFalse(reviewed["updates"])
        self.assertEqual(monitor.read()["facts"], view["facts"])
        new = update(self.root, dict(action="save", revision=reviewed["revision"], states=view["states"],
                                     facts=view["facts"] | dict.fromkeys(added, True)))
        self.assertEqual([d["jurisdiction"] for d in new["drafts"]], ["TX", "GA"] + codes)
        for draft in new["drafts"]:
            self.assertTrue(draft["placeholders"])
            self.assertFalse(draft["approved"] or draft["complete"])
        self.assertEqual(release_context(self.root, "website", "website", handoff=True)[1],
                         ("TX_NOTICE_REVIEW", "GA_CANCELLATION_REVIEW", *(check for _, check in added.values())))
        for provider in videos:
            expected = ("YOUTUBE_PAID_PROMOTION",) if provider == "youtube_studio" else ()
            self.assertEqual(release_context(self.root, provider, "video", handoff=True)[1], expected)

    def test_only_known_video_routes_exclude_website_guidance(self):
        for provider in ("", "unknown", "instagram", "website"):
            self.assertTrue(rules.applies("MI", provider))
        with patch.dict(sys.modules, {"bootstrap.creator_connections": None}):
            self.assertTrue(rules.applies("MI", "facebook"))
        with self.version("US", "Updated general guidance"):
            for provider in ("facebook", "linkedin"):
                self.assertEqual(self.reason(provider), "CHECK_GUIDANCE_VERSION")

    def test_new_website_topics_with_every_combination_of_answers(self):
        for group in GROUPS:
            self.check_website_topics(group)

    def check_website_topics(self, group):
        for selections in product((True, False, None), repeat=len(group)):
            facts = dict(catalog.DEFAULT_FACTS, endorsement=False)
            facts.update(zip(group, selections, strict=True))
            selected, _ = catalog.validate([], facts)
            self.assertEqual(selected, [code for key, (code, _) in group.items() if facts[key]])
            self.assertEqual(catalog.required_checks(selected, facts, "website"),
                             tuple(check for key, (_, check) in group.items() if facts[key]))
            self.assertEqual(catalog.required_checks(selected, facts, "video"), ())
            questions = [q for q in catalog.guidance([code for code, _ in group.values()], facts, [])
                         if q["fact"] in group]
            self.assertEqual([(item["jurisdiction"], bool(item["draft"])) for item in questions],
                             [(code, bool(facts[key])) for key, (code, _) in group.items() if facts[key] is not False])

    def test_all_region_selections_and_fact_combinations(self):
        # Exercise the previous thirteen-fact space separately from combinations of the new questions.
        size = len(catalog.DEFAULT_FACTS)
        codes = ["CA", "CO", "TX", "VA", "DE", "IA", "MN", "UT", "KY", "MD", "NE", "TN"]
        codes.extend(code for code, _ in ADDED.values())
        for region in catalog.STATE_NAMES:
            count = 13 if region == "DC" else 5
            for known in product((True, False, None), repeat=count):
                values = known + (None,) * (size - count)
                facts = dict(zip(catalog.DEFAULT_FACTS, values, strict=True))
                selected, result = catalog.validate([region], facts)
                self.assertEqual(result, facts)
                self.assertIsNone(facts["youtube_paid_promotion"])
                for code, flag in zip(codes, values[1:len(codes)+1], strict=True):
                    self.assertEqual(code in selected, region == code or flag is True)
                website = catalog.required_checks(selected, result, "website")
                self.assertEqual(len(website), sum(x is True for x in values))
                self.assertEqual(catalog.required_checks(selected, result, "video"),
                                 ("ENDORSEMENT_PLACEMENT",) if values[0] else ())
