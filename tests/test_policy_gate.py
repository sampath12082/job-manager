import copy
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from jobmgr import attestation as attest

from jobmgr.consent import ConsentStore, VerifiedConsent
from jobmgr.contracts import ActionContext
from jobmgr.policy_gate import decide, decide_mark_applied, load_policy, quality_outcome, score_band
from jobmgr.schema_check import SchemaReport
from jobmgr.transactional_ledger import ConflictError

from helpers import POLICY_PATH, live_schema_report, sqlite_connector, temp_dir

USAGE = {"invitations": 0, "pending_invitations": 0, "messages": 0, "applications": 0}
TARGET = "linkedin:abc"
TODAY = "2026-11-29"
NOW = "2026-11-29 19:30"
OWNER = "Sampath Kumar Asealu"


def ctx(action_type, target=TARGET):
    return ActionContext("RUN-2026-11-29-1930", "task-1", f"a-{action_type}-1", action_type, target)


def live_policy():
    """Policy with the ledger switch on. Tests use it to exercise rules behind the switch."""
    p = load_policy(POLICY_PATH)
    p["ledger"]["transactional"] = True
    p["applications"]["consent_source"] = "verified_store"
    # Test-only: exercise the rules behind the auto-send switch. Shipped policy keeps these false.
    p["outreach"]["auto_send_invitations"] = True
    p["outreach"]["auto_send_messages"] = True
    p["caps"].update(daily_invitations=20, pending_invitation_ceiling=200,
                     daily_messages=10, daily_applications=10)
    return p


_KEY = Ed25519PrivateKey.generate()
RUN_ID = "RUN-2026-11-29-1930"


def _schema_body(report):
    return {"status": report.status, "diagnostics": report.diagnostics,
            "captured_at": report.captured_at, "source": report.source}


def side_effect_facts(now=NOW, healthy=True, schema=None, run_id=RUN_ID, key=None, sign_key=None):
    report = schema or live_schema_report()
    signer = sign_key or _KEY
    issued = now
    return {
        "attestation_public_key": key or _KEY.public_key(),
        "run_id": run_id,
        "now": now,
        "schema_check": report,
        "ledger_attestation": attest.sign(signer, "ledger", RUN_ID, "1.4.0", issued, {"healthy": healthy}),
        "schema_attestation": attest.sign(signer, "schema", RUN_ID, "1.4.0", issued, _schema_body(report)),
    }


def issued_consent(app_id=TARGET, scope="apply", granted="2026-11-01", expires="2026-12-31"):
    d = temp_dir()
    store = ConsentStore(sqlite_connector(d.name), approved_grantors=[OWNER], scope=scope)
    store.install()
    store.grant(app_id, OWNER, granted, expires, "owner_message:chat-29nov-1")
    c = store.lookup(app_id, TODAY)
    d.cleanup()
    return c


def apply_facts(**over):
    f = {**side_effect_facts(), "consent": issued_consent(), "today": TODAY,
         "required_answers_verified": True, "jd_coverage_pct": 80, "interview_score": 78}
    f.update(over)
    return f


class ShippedPolicyTests(unittest.TestCase):
    def test_ledger_switch_off_and_no_consent_source_in_shipped_policy(self):
        p = load_policy(POLICY_PATH)
        self.assertFalse(p["ledger"]["transactional"])
        self.assertEqual(p["applications"]["consent_source"], "none")

    def test_every_side_effect_blocked_in_shipped_policy(self):
        p = load_policy(POLICY_PATH)
        p["caps"].update(daily_invitations=5, pending_invitation_ceiling=40,
                         daily_messages=5, daily_applications=10)
        for action in p["side_effect_actions"]:
            d = decide(ctx(action), p, USAGE, apply_facts())
            self.assertFalse(d.allowed, action)
            self.assertIn("transactional ledger", d.reason)

    def test_shipped_caps_match_strategy_pacing(self):
        p = load_policy(POLICY_PATH)
        self.assertEqual(p["caps"]["daily_invitations"], 5)
        self.assertEqual(p["caps"]["pending_invitation_ceiling"], 40)

    def test_linkedin_authorization_recorded_with_source(self):
        auth = load_policy(POLICY_PATH)["authorization"]["linkedin_auto_send"]
        self.assertIn("let linkedin send automatically", auth["source"])
        self.assertIn(auth["status"], {"granted", "unverified"})

    def test_shipped_policy_is_draft_only_while_authorization_unverified(self):
        p = load_policy(POLICY_PATH)
        auth = p["authorization"]["linkedin_auto_send"]
        if auth["status"] != "granted":
            self.assertFalse(p["outreach"]["auto_send_invitations"])
            self.assertFalse(p["outreach"]["auto_send_messages"])
            isolated = load_policy(POLICY_PATH)
            isolated["ledger"]["transactional"] = True
            d = decide(ctx("send_invitation"), isolated, {**USAGE, "pending_invitations": 5}, side_effect_facts())
            self.assertFalse(d.allowed)
            self.assertIn("auto_send", d.reason)


class SideEffectGateTests(unittest.TestCase):
    def setUp(self):
        self.policy = live_policy()

    def test_side_effect_allowed_with_switch_attestation_and_schema(self):
        d = decide(ctx("send_invitation"), self.policy, {**USAGE, "pending_invitations": 5}, side_effect_facts())
        self.assertTrue(d.allowed, d.reason)

    def test_switch_alone_is_not_enough_without_attestation(self):
        d = decide(ctx("send_invitation"), self.policy, USAGE, {"schema_check": live_schema_report(), "now": NOW})
        self.assertFalse(d.allowed)
        self.assertIn("attestation", d.reason)

    def test_unhealthy_attestation_blocks(self):
        d = decide(ctx("send_message"), self.policy, USAGE, side_effect_facts(healthy=False))
        self.assertIn("attestation", d.reason)

    def test_schema_drift_blocks_side_effect(self):
        drift = SchemaReport("drift", ["missing column: 'Industry'"], "2026-11-29 19:20", "test")
        d = decide(ctx("send_message"), self.policy, USAGE, side_effect_facts(schema=drift))
        self.assertIn("schema drift", d.reason)
        self.assertIn("Industry", d.reason)

    def test_stale_schema_capture_blocks(self):
        d = decide(ctx("send_message"), self.policy, USAGE, side_effect_facts(now="2026-11-30 09:00"))
        self.assertIn("stale", d.reason)

    def test_missing_schema_check_blocks(self):
        f = side_effect_facts()
        del f["schema_check"], f["schema_attestation"]
        d = decide(ctx("send_message"), self.policy, USAGE, f)
        self.assertIn("schema attestation", d.reason)


class PolicyGateTests(unittest.TestCase):
    def setUp(self):
        self.policy = live_policy()

    def test_withdrawal_and_sent_invitation_edits_forbidden(self):
        for action in ("withdraw_invitation", "edit_sent_invitation", "resend_sent_invitation"):
            self.assertFalse(decide(ctx(action), self.policy, USAGE, side_effect_facts()).allowed, action)

    def test_credential_and_challenge_actions_always_denied(self):
        for action in ("enter_password", "solve_captcha", "enter_otp"):
            self.assertIn(action, self.policy["forbidden_actions"])
            d = decide(ctx(action), self.policy, USAGE, side_effect_facts())
            self.assertFalse(d.allowed, action)
            self.assertIn("forbidden", d.reason)

    def test_auto_send_flag_off_blocks_sending(self):
        self.policy["outreach"]["auto_send_invitations"] = False
        self.policy["outreach"]["auto_send_messages"] = False
        d = decide(ctx("send_message"), self.policy, USAGE, side_effect_facts())
        self.assertIn("draft only", d.reason)

    def test_outreach_switch_off_blocks_sending(self):
        self.policy["outreach"]["switch"] = "OFF"
        self.assertFalse(decide(ctx("send_message"), self.policy, USAGE, side_effect_facts()).allowed)

    def test_daily_and_pending_caps_block(self):
        d = decide(ctx("send_invitation"), self.policy, {**USAGE, "invitations": 20}, side_effect_facts())
        self.assertIn("daily invitation cap", d.reason)
        d = decide(ctx("send_invitation"), self.policy, {**USAGE, "pending_invitations": 200}, side_effect_facts())
        self.assertIn("pending invitation ceiling", d.reason)

    def test_unconfigured_cap_fails_closed(self):
        self.policy["caps"]["daily_invitations"] = None
        d = decide(ctx("send_invitation"), self.policy, USAGE, side_effect_facts())
        self.assertIn("fail closed", d.reason)

    def test_missing_usage_counts_fail_closed(self):
        self.assertFalse(decide(ctx("send_message"), self.policy, {"invitations": 0}, side_effect_facts()).allowed)
        self.assertFalse(decide(ctx("send_message"), self.policy, None, side_effect_facts()).allowed)

    def test_unknown_action_fails_closed(self):
        self.assertFalse(decide(ctx("delete_everything"), self.policy, USAGE, side_effect_facts()).allowed)

    def test_apply_allowed_when_all_facts_pass(self):
        self.assertTrue(decide(ctx("apply"), self.policy, USAGE, apply_facts()).allowed)

    def test_apply_blocked_without_trusted_consent_source(self):
        self.policy["applications"]["consent_source"] = "none"
        d = decide(ctx("apply"), self.policy, USAGE, apply_facts())
        self.assertIn("no trusted consent source", d.reason)

    def test_dict_consent_refused(self):
        d = decide(ctx("apply"), self.policy, USAGE, apply_facts(consent={"application_id": TARGET}))
        self.assertIn("dicts are refused", d.reason)

    def test_forged_verified_consent_refused(self):
        forged = VerifiedConsent(TARGET, "apply", OWNER, "2026-11-01", "2026-12-31", "owner_message:x")
        d = decide(ctx("apply"), self.policy, USAGE, apply_facts(consent=forged))
        self.assertIn("issued by the consent store", d.reason)

    def test_consent_for_other_application_refused(self):
        other = issued_consent(app_id="other:job")
        d = decide(ctx("apply"), self.policy, USAGE, apply_facts(consent=other))
        self.assertIn("different application", d.reason)

    def test_consent_missing_today_fails_closed(self):
        d = decide(ctx("apply"), self.policy, USAGE, apply_facts(today=None))
        self.assertIn("today's date not supplied", d.reason)

    def test_consent_outside_window_refused(self):
        expired = issued_consent(expires="2026-11-20")
        self.assertIsNone(expired)  # lookup() already refuses expired consent
        future = issued_consent(granted="2026-12-01")
        self.assertIsNone(future)

    def test_apply_needs_verified_answers_and_band_and_coverage(self):
        self.assertIn("required answers", decide(ctx("apply"), self.policy, USAGE,
                                                 apply_facts(required_answers_verified=False)).reason)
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
        self.assertIsNone(score_band(None, self.policy))
        self.assertIsNone(score_band(101, self.policy))

    def test_quality_outcome_and_critical_failures(self):
        self.assertEqual(quality_outcome(96, [], self.policy), "PASS")
        self.assertEqual(quality_outcome(80, [], self.policy), "RETRY")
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
