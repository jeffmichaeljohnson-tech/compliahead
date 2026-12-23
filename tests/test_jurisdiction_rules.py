"""US review selection with synthetic, explicit inputs."""
from pathlib import Path
import sys
import unittest
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap.jurisdiction_rules import (COVERED, COVERED_STATES, DEFAULT_FACTS, STATE_NAMES, TOPICS, guidance,
                                           required_checks, validate)


class JurisdictionTests(unittest.TestCase):
    def test_all_states_and_separate_district_have_selected_topics(self):
        self.assertEqual(len(STATE_NAMES), 51)
        self.assertEqual(COVERED_STATES, {"CA", "CO", "DE", "IA", "KY", "MD", "MN", "MT", "NE", "NH",
                                   "RI", "TN", "TX", "UT", "VA", "WA", "CT", "FL", "IN", "NJ",
                                   "IL", "NC", "NY", "VT", "HI", "MA", "ME", "GA", "ID", "MI", "ND",
                                   "OH", "PA", "WI", "WV", "AZ", "KS", "LA", "MO", "SC", "WY",
                                   "AK", "AL", "AR", "MS", "NM", "NV", "OK", "OR", "SD"})
        self.assertEqual(len(COVERED_STATES), 50)
        self.assertEqual(COVERED, COVERED_STATES | {"DC"})
        self.assertEqual([item["fact"] for item in guidance(["DC"], DEFAULT_FACTS, [])],
                         ["endorsement", "dc_trial", "dc_pricing"])
        self.assertEqual({item.jurisdiction for item in TOPICS}, COVERED | {"US"})
        self.assertEqual({urlsplit(item.source_url).hostname for item in TOPICS},
                         {"www.ftc.gov", "leginfo.legislature.ca.gov", "coag.gov",
                          "law.lis.virginia.gov", "www.texasattorneygeneral.gov", "delcode.delaware.gov",
                          "www.legis.iowa.gov", "www.revisor.mn.gov", "le.utah.gov", "apps.legislature.ky.gov",
                          "mgaleg.maryland.gov", "www.nebraskalegislature.gov", "www.tn.gov",
                          "archive.legmt.gov", "gc.nh.gov", "webserver.rilegislature.gov", "app.leg.wa.gov",
                          "portal.ct.gov", "www.flsenate.gov", "www.in.gov", "pub.njleg.state.nj.us",
                          "www.ilga.gov", "www.ncleg.gov", "www.nysenate.gov", "legislature.vermont.gov",
                          "data.capitol.hawaii.gov", "www.mass.gov", "legislature.maine.gov",
                          "consumer.georgia.gov", "legislature.idaho.gov", "legislature.mi.gov", "ndlegis.gov",
                          "codes.ohio.gov", "www.legis.state.pa.us", "datcp.wi.gov", "code.wvlegislature.gov",
                          "www.azleg.gov", "www.kslegislature.gov", "www.legis.la.gov", "revisor.mo.gov",
                          "www.scstatehouse.gov", "wyoleg.gov", "www.commerce.alaska.gov",
                          "www.revenue.alabama.gov", "arkleg.state.ar.us", "www.dor.ms.gov",
                          "www.tax.newmexico.gov", "www.leg.state.nv.us", "oklegislature.gov",
                          "www.oregonlegislature.gov", "sdlegislature.gov", "oag.ca.gov",
                          "code.dccouncil.gov", "legislation.nysenate.gov"})

    def test_studio_maps_all_fact_questions_and_official_links(self):
        script = Path(__file__).resolve().parents[1] / "apps/command_center/static/policy_review.js"
        js = script.read_text(encoding="utf-8")
        labels = js.split("const factLabels = {", 1)[1].split("};", 1)[0]
        hosts = js.split("const sourceHosts = new Set([", 1)[1].split("]);", 1)[0]
        for item in TOPICS:
            self.assertIn(f'{item.fact}: "', labels)
            if item.jurisdiction != "US":
                self.assertIn(f'{item.fact}: "{item.jurisdiction}"', js)
            self.assertIn(f'"{urlsplit(item.source_url).hostname}"', hosts)

    def test_no_invented_answers(self):
        answers = {k: False for k in DEFAULT_FACTS}
        self.assertEqual(guidance(["CA", "CO"], answers, []), [])
        questions = guidance(["CA", "CO"], DEFAULT_FACTS, [])
        self.assertEqual(len(questions), 6)
        self.assertTrue(all(item["applicability"] == "unknown" and not item["draft"] for item in questions))
        for states, facts in ((["ZZ"], answers), (["ca"], answers), (["CO", "CO"], answers),
                              ([], {}), ([], dict(answers, endorsement=1)), ([], dict(answers, extra=True))):
            with self.assertRaises(ValueError):
                validate(states, facts)

    def test_questions_drafts_and_checks_are_applied_to_the_right_route(self):
        answers = {k: True for k in DEFAULT_FACTS}
        self.assertEqual(validate([], answers)[0], sorted(COVERED))
        self.assertEqual(required_checks([], answers, "website"),
                         ("ENDORSEMENT_PLACEMENT", "CA_NOTICE_REVIEW", "CO_SIGNAL_REVIEW",
                          "TX_NOTICE_REVIEW", "VA_APPEAL_REVIEW", "DE_CONTACT_REVIEW", "IA_APPEAL_REVIEW",
                          "MN_UPDATE_REVIEW", "UT_PURPOSES_REVIEW", "KY_APPEAL_REVIEW",
                          "MD_CONSENT_REVIEW", "NE_CATEGORIES_REVIEW", "TN_RIGHTS_REVIEW",
                          "MT_LANGUAGES_REVIEW", "NH_REQUESTS_REVIEW", "RI_DISCLOSURE_REVIEW",
                          "WA_HEALTH_LINK_REVIEW", "CT_OPT_OUT_LINK_REVIEW", "FL_ANNUAL_NOTICE_REVIEW",
                          "IN_SHARING_REVIEW", "NJ_CHANGES_REVIEW", "IL_BIOMETRICS_REVIEW",
                          "NC_RENEWAL_REVIEW", "NY_WITHDRAWAL_REVIEW", "VT_CANCELLATION_REVIEW",
                          "HI_TRIAL_REVIEW", "MA_RECURRING_FEE_REVIEW", "ME_RENEWAL_CONSENT_REVIEW",
                          "GA_CANCELLATION_REVIEW", "ID_RENEWAL_REMINDER_REVIEW", "MI_FREE_OFFER_REVIEW",
                          "ND_RENEWAL_CHANGE_REVIEW", "OH_OFFER_TERMS_REVIEW", "PA_SPONSORSHIP_REVIEW",
                          "WI_FUTURE_PRICE_REVIEW", "WV_QUANTITY_REVIEW", "AZ_DISTRIBUTION_REVIEW",
                          "KS_PROOF_REVIEW", "LA_RENEWAL_REVIEW", "MO_MATERIAL_TERMS_REVIEW",
                          "SC_SELECTION_REVIEW", "WY_WARRANTY_REVIEW", "AK_EMBLEM_REVIEW",
                          "AL_REMOTE_SALES_REVIEW", "AR_CANCELLATION_REVIEW", "MS_REMOTE_SALES_REVIEW",
                          "NM_RECEIPTS_REVIEW", "NV_TRACKING_REVIEW", "OK_ORIGIN_REVIEW",
                          "OR_ACKNOWLEDGMENT_REVIEW", "SD_SAVINGS_REVIEW", "CA_DIGITAL_LICENSE_REVIEW",
                          "CA_REMINDER_REVIEW", "CA_LIKENESS_REVIEW", "DC_TRIAL_REVIEW", "DC_PRICING_REVIEW",
                          "FL_LIKENESS_REVIEW", "IL_IDENTITY_REVIEW", "IL_CANCELLATION_REVIEW",
                          "NY_SYNTHETIC_REVIEW", "NY_LIKENESS_REVIEW", "NY_RENEWAL_REVIEW",
                          "UT_AI_CHAT_REVIEW", "WA_IDENTITY_REVIEW"))
        self.assertEqual(required_checks([], answers, "video"), ("ENDORSEMENT_PLACEMENT",))
        docs = [dict(kind="privacy", provider="youtube_studio", topics=["effective_date", "opt_out_signal"]),
                dict(kind="privacy", provider="", topics=["effective_date"])]
        results = {item["fact"]: item for item in guidance([], answers, docs)}
        self.assertIn("1 of 1", results["california_notice"]["detail"])
        self.assertIn("0 of 1", results["colorado_opt_out"]["detail"])
        self.assertTrue(all(item["draft"] and item["supporting_quote"] for item in results.values()))
