import unittest
from pathlib import Path

from jobmgr.contracts import ActionContext
from jobmgr.policy_gate import decide, decide_mark_applied, load_policy, quality_outcome, score_band

POLICY_PATH = Path(__file__).resolve().parents[1] / "policy" / "policy.v1.json"
USAGE = {"invitations": 0, "pending_invitations": 0, "messages": 0, "applications": 0}
TARGET = "linkedin:abc"
TODAY = "2026-11-29"


def ctx(action_type, target=TARGET):
    return ActionContext("RUN-2026-11-29-0720", "task-1", f"a-{action_type}-1", action_type, target)


def live_policy():
    """Policy as shipped, with the ledger switched on. Only for testing rules behind the ledger gate."""
    p = load_policy(POLICY_PATH)
    p["ledger"]["transactional"] = True
    return p


def good_consent(app_id=TARGET, granted_by="Sampath Kumar Asealu", scope="apply",
                 granted_at="2026-11-01", expires_at="2026-12-31"):
    return {"application_id": app_id, "granted_by": granted_by, "granted_at": granted_at,
            "expires_at": expires_at, "scope": scope}


def apply_facts(**over):
    f = {"consent": good_consent(), "today": TODAY, "required_answers_verified": True,
         "jd_coverage_pct": 80, "interview_score": 78}
    f.update(over)
    return f


class ShippedPolicyTests(unittest.TestCase):
    def test_ledger_not_transactional_in_shipped_policy(self):
        self.assertFalse(load_policy(POLICY_PATH)["ledger"]["transactional"])

    def test_every_side_effect_blocked_while_ledger_not_transactional(self):
        p = load_policy(POLICY_PATH)
        p["caps"].update(daily_invitations=5, pending_invitation_ceiling=40,
                         daily_messages=5, daily_applications=10)
        for action in p["side_effect_actions"]:
            d = decide(ctx(action), p, USAGE, apply_facts())
            self.assertFalse(d.allowed, action)
            self.assertIn("transactional ledger required", d.reason)

    def test_shipped_caps_match_strategy_pacing(self):
        p = load_policy(POLICY_PATH)
        self.assertEqual(p["caps"]["daily_invitations"], 5)
        self.assertEqual(p["caps"]["pending_invitation_ceiling"], 40)
        self.assertEqual(p["caps"]["daily_messages"], 5)
        self.assertEqual(p["caps"]["daily_applications"], 10)

    def test_unconfigured_cap_fails_closed(self):
        p = live_policy()
        p["caps"]["daily_invitations"] = None
        d = decide(ctx("send_invitation"), p, USAGE)
        self.assertFalse(d.allowed)
        self.assertIn("fail closed", d.reason)


class PolicyGateTests(unittest.TestCase):
    def setUp(self):
        self.policy = live_policy()
        self.policy["caps"].update(daily_invitations=20, pending_invitation_ceiling=200,
                                   daily_messages=10, daily_applications=10)

    def test_withdrawal_and_sent_invitation_edits_forbidden(self):
        for action in ("withdraw_invitation", "edit_sent_invitation", "resend_sent_invitation"):
            self.assertFalse(decide(ctx(action), self.policy, USAGE).allowed, action)

    def test_invitation_allowed_under_caps_when_auto_send_on(self):
        d = decide(ctx("send_invitation"), self.policy, {**USAGE, "invitations": 5, "pending_invitations": 50})
        self.assertTrue(d.allowed)

    def test_auto_send_flag_off_blocks_sending(self):
        self.policy["outreach"]["auto_send_invitations"] = False
        self.policy["outreach"]["auto_send_messages"] = False
        self.assertFalse(decide(ctx("send_invitation"), self.policy, USAGE).allowed)
        d = decide(ctx("send_message"), self.policy, USAGE)
        self.assertIn("draft only", d.reason)

    def test_outreach_switch_off_blocks_sending(self):
        self.policy["outreach"]["switch"] = "OFF"
        self.assertFalse(decide(ctx("send_message"), self.policy, USAGE).allowed)

    def test_daily_and_pending_caps_block(self):
        d = decide(ctx("send_invitation"), self.policy, {**USAGE, "invitations": 20})
        self.assertIn("daily invitation cap", d.reason)
        d = decide(ctx("send_invitation"), self.policy, {**USAGE, "pending_invitations": 200})
        self.assertIn("pending invitation ceiling", d.reason)

    def test_missing_usage_counts_fail_closed(self):
        self.assertFalse(decide(ctx("send_invitation"), self.policy, {"invitations": 0}).allowed)
        self.assertFalse(decide(ctx("send_invitation"), self.policy, None).allowed)

    def test_unknown_action_fails_closed(self):
        self.assertFalse(decide(ctx("delete_everything"), self.policy, USAGE).allowed)

    def test_apply_allowed_when_all_facts_pass(self):
        self.assertTrue(decide(ctx("apply"), self.policy, USAGE, apply_facts()).allowed)

    def test_apply_needs_consent_record(self):
        d = decide(ctx("apply"), self.policy, USAGE, apply_facts(consent=None))
        self.assertIn("no consent record", d.reason)

    def test_consent_must_come_from_approved_grantor(self):
        d = decide(ctx("apply"), self.policy, USAGE, apply_facts(consent=good_consent(granted_by="Someone Else")))
        self.assertIn("not an approved grantor", d.reason)

    def test_consent_must_cover_apply_scope(self):
        d = decide(ctx("apply"), self.policy, USAGE, apply_facts(consent=good_consent(scope="send_message")))
        self.assertIn("scope", d.reason)

    def test_consent_must_match_this_application(self):
        d = decide(ctx("apply"), self.policy, USAGE, apply_facts(consent=good_consent(app_id="other:job")))
        self.assertIn("different application", d.reason)

    def test_consent_must_be_in_date_window(self):
        expired = good_consent(expires_at="2026-11-20")
        self.assertIn("not in effect", decide(ctx("apply"), self.policy, USAGE, apply_facts(consent=expired)).reason)
        future = good_consent(granted_at="2026-12-01")
        self.assertIn("not in effect", decide(ctx("apply"), self.policy, USAGE, apply_facts(consent=future)).reason)

    def test_consent_needs_today_supplied(self):
        d = decide(ctx("apply"), self.policy, USAGE, apply_facts(today=None))
        self.assertIn("today's date not supplied", d.reason)

    def test_consent_record_incomplete(self):
        c = good_consent()
        del c["expires_at"]
        self.assertIn("incomplete", decide(ctx("apply"), self.policy, USAGE, apply_facts(consent=c)).reason)

    def test_apply_needs_verified_answers(self):
        d = decide(ctx("apply"), self.policy, USAGE, apply_facts(required_answers_verified=False))
        self.assertIn("required answers", d.reason)

    def test_apply_needs_jd_coverage_and_priority3_band(self):
        self.assertFalse(decide(ctx("apply"), self.policy, USAGE, apply_facts(jd_coverage_pct=65)).allowed)
        self.assertFalse(decide(ctx("apply"), self.policy, USAGE, apply_facts(interview_score=92)).allowed)

    def test_apply_daily_cap_blocks(self):
        d = decide(ctx("apply"), self.policy, {**USAGE, "applications": 10}, apply_facts())
        self.assertIn("daily application cap", d.reason)

    def test_applied_needs_portal_confirmation(self):
        self.assertFalse(decide_mark_applied(False, self.policy).allowed)
        self.assertTrue(decide_mark_applied(True, self.policy).allowed)


class ScoringTests(unittest.TestCase):
    def setUp(self):
        self.policy = load_policy(POLICY_PATH)

    def test_score_bands(self):
        self.assertEqual(score_band(92, self.policy)["action"], "priority1_referral_first_expedite")
        self.assertEqual(score_band(78, self.policy)["action"], "priority3_direct_apply")
        self.assertEqual(score_band(64, self.policy)["action"], "reject_with_reason")
        self.assertIsNone(score_band(None, self.policy))
        self.assertIsNone(score_band(101, self.policy))

    def test_quality_outcome_and_critical_failures(self):
        self.assertEqual(quality_outcome(96, [], self.policy), "PASS")
        self.assertEqual(quality_outcome(91, [], self.policy), "PASS_WITH_WARNINGS")
        self.assertEqual(quality_outcome(80, [], self.policy), "RETRY")
        self.assertEqual(quality_outcome(70, [], self.policy), "BLOCKED")
        self.assertEqual(quality_outcome(99, ["fabricated experience"], self.policy), "BLOCKED")
        self.assertEqual(quality_outcome(None, [], self.policy), "BLOCKED")


class ContractTests(unittest.TestCase):
    def test_bad_ids_rejected(self):
        with self.assertRaises(ValueError):
            ActionContext("", "t", "a", "apply", "x")
        with self.assertRaises(ValueError):
            ActionContext("RUN 1", "t", "a", "apply", "x")


if __name__ == "__main__":
    unittest.main()
