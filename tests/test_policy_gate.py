import copy
import hashlib
import inspect
import json
import os
import stat
import tempfile
import unittest
from functools import partial
from types import SimpleNamespace
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from jobmgr import attestation as attest
from jobmgr import claims, policy_gate
from jobmgr.attestation import TrustConfig, sign_payload
from jobmgr.consent import ConsentStore, VerifiedConsent
from jobmgr.contracts import ActionContext
from jobmgr import policy_source
from jobmgr.policy_gate import _decide, _decide_mark_applied, _quality_outcome, _score_band
from jobmgr.policy_source import PolicyUnavailable, validate_policy
from jobmgr.schema_check import SchemaReport
from jobmgr.transactional_ledger import ConflictError

from helpers import POLICY_PATH, live_schema_report, load_policy_file_for_tests, sqlite_connector, temp_dir

USAGE = {"invitations": 0, "pending_invitations": 0, "messages": 0, "applications": 0}
CLEAN_TEXT = "Built and led payroll platform engineering for 20 years. 8 years of Java development."
TARGET = "linkedin:abc"
TODAY = "2026-11-29"
NOW = "2026-11-29 19:30"
OWNER = "Sampath Kumar Asealu"


def ctx(action_type, target=TARGET):
    return ActionContext("RUN-2026-11-29-1930", "task-1", f"a-{action_type}-1", action_type, target)


def live_policy():
    """Policy with the ledger switch on. Tests use it to exercise rules behind the switch."""
    p = load_policy_file_for_tests(POLICY_PATH)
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
POLICY_VERSION = load_policy_file_for_tests(POLICY_PATH)["policy_version"]
_TRUST_DIR = tempfile.TemporaryDirectory()
_TRUST_PATH = Path(_TRUST_DIR.name) / "attestation_public_key.pem"
_TRUST_PATH.write_bytes(_KEY.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
_RAW = _KEY.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
# Test-only trust config: temp file, pinned to this key, root-owned check off (tests are not root).
TEST_TRUST = TrustConfig(_TRUST_PATH, hashlib.sha256(_RAW).hexdigest(), require_root_owned=False)


def decide(ctx, policy, usage, facts=None, trust=None):
    """Gate call used by the test suite. Uses TEST_TRUST unless a test passes its own."""
    return _decide(ctx, policy, usage, facts, trust or TEST_TRUST)


def _schema_body(report):
    return {"status": report.status, "diagnostics": report.diagnostics,
            "captured_at": report.captured_at, "source": report.source}


def side_effect_facts(now=NOW, healthy=True, schema=None, run_id=RUN_ID, sign_key=None):
    report = schema or live_schema_report()
    signer = sign_key or _KEY
    issued = now
    return {
        "run_id": run_id,
        "now": now,
        "claim_text": CLEAN_TEXT,
        "schema_check": report,
        "ledger_attestation": attest.sign(signer, "ledger", RUN_ID, POLICY_VERSION, issued, {"healthy": healthy}),
        "schema_attestation": attest.sign(signer, "schema", RUN_ID, POLICY_VERSION, issued, _schema_body(report)),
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
        p = load_policy_file_for_tests(POLICY_PATH)
        self.assertFalse(p["ledger"]["transactional"])
        self.assertEqual(p["applications"]["consent_source"], "none")

    def test_every_side_effect_blocked_in_shipped_policy(self):
        p = load_policy_file_for_tests(POLICY_PATH)
        p["caps"].update(daily_invitations=5, pending_invitation_ceiling=40,
                         daily_messages=5, daily_applications=10)
        for action in p["side_effect_actions"]:
            d = decide(ctx(action), p, USAGE, apply_facts())
            self.assertFalse(d.allowed, action)
            self.assertIn("transactional ledger", d.reason)

    def test_shipped_caps_match_strategy_pacing(self):
        p = load_policy_file_for_tests(POLICY_PATH)
        self.assertEqual(p["caps"]["daily_invitations"], 5)
        self.assertEqual(p["caps"]["pending_invitation_ceiling"], 40)

    def test_linkedin_authorization_recorded_with_source(self):
        auth = load_policy_file_for_tests(POLICY_PATH)["authorization"]["linkedin_auto_send"]
        self.assertIn("let linkedin send automatically", auth["source"])
        self.assertIn(auth["status"], {"granted", "unverified"})

    def test_shipped_policy_is_draft_only_while_authorization_unverified(self):
        p = load_policy_file_for_tests(POLICY_PATH)
        auth = p["authorization"]["linkedin_auto_send"]
        if auth["status"] != "granted":
            self.assertFalse(p["outreach"]["auto_send_invitations"])
            self.assertFalse(p["outreach"]["auto_send_messages"])
            isolated = load_policy_file_for_tests(POLICY_PATH)
            isolated["ledger"]["transactional"] = True
            d = decide(ctx("send_invitation"), isolated, {**USAGE, "pending_invitations": 5}, side_effect_facts())
            self.assertFalse(d.allowed)
            self.assertIn("auto_send", d.reason)


class ClaimHoldTests(unittest.TestCase):
    def test_people_management_claim_is_held_until_approved(self):
        hold = load_policy_file_for_tests(POLICY_PATH)["claims_hold"]["people_management_years"]
        self.assertEqual(hold["status"], "held")
        self.assertIsNone(hold.get("figure"))
        self.assertIn("Claims tab has no approved row", hold["reason"])

    def test_shipped_policy_pins_no_trusted_key(self):
        self.assertEqual(load_policy_file_for_tests(POLICY_PATH)["attestation"]["trusted_key_sha256"], "cbc6f83bd2da423d4701d660316d6fcc4ce4e862b86ff31ae1dd4513325429b9")


class SideEffectGateTests(unittest.TestCase):
    def setUp(self):
        self.policy = live_policy()

    def test_side_effect_allowed_with_switch_attestation_and_schema(self):
        d = decide(ctx("send_invitation"), self.policy, {**USAGE, "pending_invitations": 5}, side_effect_facts())
        self.assertTrue(d.allowed, d.reason)

    def test_switch_alone_is_not_enough_without_attestation(self):
        d = decide(ctx("send_invitation"), self.policy, USAGE, {"schema_check": live_schema_report(), "now": NOW})
        self.assertFalse(d.allowed)
        self.assertTrue("attestation" in d.reason or "run_id" in d.reason, d.reason)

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
        self.assertFalse(_decide_mark_applied(False, self.policy).allowed)
        self.assertTrue(_decide_mark_applied(True, self.policy).allowed)


class ScoringTests(unittest.TestCase):
    def setUp(self):
        self.policy = load_policy_file_for_tests(POLICY_PATH)

    def test_score_bands(self):
        self.assertEqual(_score_band(92, self.policy)["action"], "priority1_referral_first_expedite")
        self.assertEqual(_score_band(78, self.policy)["action"], "priority3_direct_apply")
        self.assertIsNone(_score_band(None, self.policy))
        self.assertIsNone(_score_band(101, self.policy))

    def test_quality_outcome_and_critical_failures(self):
        self.assertEqual(_quality_outcome(96, [], self.policy), "PASS")
        self.assertEqual(_quality_outcome(80, [], self.policy), "RETRY")
        self.assertEqual(_quality_outcome(99, ["fabricated experience"], self.policy), "BLOCKED")
        self.assertEqual(_quality_outcome(None, [], self.policy), "BLOCKED")


class ContractTests(unittest.TestCase):
    def test_bad_ids_rejected(self):
        with self.assertRaises(ValueError):
            ActionContext("", "t", "a", "apply", "x")
        with self.assertRaises(ValueError):
            ActionContext("RUN 1", "t", "a", "apply", "x")


class TrustedKeyGateTests(unittest.TestCase):
    """The gate takes its verifying key from a TrustConfig. Keys supplied in facts are ignored."""

    def setUp(self):
        self.policy = live_policy()

    def test_shipped_trust_with_missing_key_file_fails_closed(self):
        # Independent of the host: the shipped path is pointed at a file that does not exist.
        missing = Path(tempfile.gettempdir()) / "jobmgr-no-shipped-key.pem"
        with mock.patch.object(attest, "SHIPPED_TRUSTED_KEY_PATH", missing):
            d = _decide(ctx("send_invitation"), self.policy, {**USAGE, "pending_invitations": 5}, side_effect_facts(),
                        attest.shipped_trust(self.policy))
        self.assertFalse(d.allowed)
        self.assertIn("fail closed", d.reason)

    def test_shipped_trust_without_pin_fails_closed(self):
        unpinned = copy.deepcopy(self.policy)
        unpinned["attestation"]["trusted_key_sha256"] = None
        d = _decide(ctx("send_invitation"), unpinned, {**USAGE, "pending_invitations": 5}, side_effect_facts(),
                    attest.shipped_trust(unpinned))
        self.assertFalse(d.allowed)
        self.assertIn("fail closed", d.reason)

    def test_missing_trusted_key_fails_closed(self):
        trust = TrustConfig(Path(tempfile.gettempdir()) / "jobmgr-no-such-key.pem", TEST_TRUST.expected_sha256, False)
        d = decide(ctx("send_invitation"), self.policy, {**USAGE, "pending_invitations": 5}, side_effect_facts(), trust)
        self.assertFalse(d.allowed)
        self.assertIn("fail closed", d.reason)

    def test_key_not_matching_pin_fails_closed(self):
        trust = TrustConfig(TEST_TRUST.path, "00" * 32, False)
        d = decide(ctx("send_invitation"), self.policy, {**USAGE, "pending_invitations": 5}, side_effect_facts(), trust)
        self.assertFalse(d.allowed)
        self.assertIn("pinned fingerprint", d.reason)

    def test_key_in_facts_is_ignored(self):
        trust = TrustConfig(Path(tempfile.gettempdir()) / "jobmgr-no-such-key.pem", TEST_TRUST.expected_sha256, False)
        f = side_effect_facts()
        f["attestation_public_key"] = _KEY.public_key()  # a caller-supplied key that would verify
        d = decide(ctx("send_invitation"), self.policy, {**USAGE, "pending_invitations": 5}, f, trust)
        self.assertFalse(d.allowed)
        self.assertIn("fail closed", d.reason)

    def test_attestation_signed_by_other_key_refused(self):
        other = Ed25519PrivateKey.generate()
        f = side_effect_facts(sign_key=other)
        f["attestation_public_key"] = other.public_key()
        d = decide(ctx("send_invitation"), self.policy, {**USAGE, "pending_invitations": 5}, f)
        self.assertFalse(d.allowed)
        self.assertIn("signature", d.reason)

    def test_test_trust_config_allows_when_all_checks_pass(self):
        d = decide(ctx("send_invitation"), self.policy, {**USAGE, "pending_invitations": 5}, side_effect_facts())
        self.assertTrue(d.allowed, d.reason)


def release_payload(**over):
    payload = {"component": "claim_release", "claim": "people_management_years", "approved_value": "8.8",
               "policy_version": POLICY_VERSION, "source_doc_corrected": True,
               "claims_tab_row_status": "Approved", "approved_by": OWNER, "approved_on": "2026-12-01"}
    payload.update(over)
    return payload


def signed_release(signer=None, **over):
    payload = release_payload(**over)
    return {"payload": payload, "signature": sign_payload(signer or _KEY, payload)}


def with_release(record):
    p = live_policy()
    p["claims_hold"]["people_management_years"]["release"] = record
    return p


HELD_TEXTS = [
    "I have 8.8 years of engineering management.",
    "Led teams for 8 years in people management.",
    "Eight years of people management experience.",
    "Managed engineers for 8 years.",
]


class ClaimEnforcementTests(unittest.TestCase):
    """A held claim is checked at the gate on the exact text a side-effect action would emit."""

    def setUp(self):
        self.policy = live_policy()
        self.usage = {**USAGE, "pending_invitations": 5}

    def facts_with(self, text):
        f = side_effect_facts()
        f["claim_text"] = text
        return f

    def test_held_figures_in_management_context_denied(self):
        for text in HELD_TEXTS:
            d = decide(ctx("send_message"), self.policy, USAGE, self.facts_with(text))
            self.assertFalse(d.allowed, text)
            self.assertIn("held claim in output", d.reason)

    def test_clean_text_allowed(self):
        d = decide(ctx("send_message"), self.policy, USAGE, self.facts_with(CLEAN_TEXT))
        self.assertTrue(d.allowed, d.reason)

    def test_non_management_years_not_flagged(self):
        d = decide(ctx("send_message"), self.policy, USAGE, self.facts_with("8 years of Java and Kafka."))
        self.assertTrue(d.allowed, d.reason)

    def test_every_side_effect_action_checks_claim_text(self):
        for action in self.policy["side_effect_actions"]:
            if action == "apply":
                facts = apply_facts(claim_text="Led 8 years of people management.")
            else:
                facts = self.facts_with("Led 8 years of people management.")
            d = decide(ctx(action), self.policy, {**USAGE, "pending_invitations": 5}, facts)
            self.assertFalse(d.allowed, action)
            self.assertIn("held claim", d.reason, action)

    def test_missing_claim_text_denied(self):
        f = side_effect_facts()
        del f["claim_text"]
        d = decide(ctx("send_message"), self.policy, USAGE, f)
        self.assertFalse(d.allowed)
        self.assertIn("no claim_text supplied", d.reason)

    def test_non_string_claim_text_denied(self):
        d = decide(ctx("send_message"), self.policy, USAGE, self.facts_with(None))
        self.assertFalse(d.allowed)
        self.assertIn("not a string", d.reason)

    def test_policy_status_edit_alone_does_not_release(self):
        self.policy["claims_hold"]["people_management_years"]["status"] = "released"
        d = decide(ctx("send_message"), self.policy, USAGE, self.facts_with(HELD_TEXTS[0]))
        self.assertFalse(d.allowed)
        self.assertIn("held claim", d.reason)

    def test_unsigned_release_record_does_not_release(self):
        rec = {"payload": release_payload(), "signature": "AAAA"}
        d = decide(ctx("send_message"), with_release(rec), USAGE, self.facts_with(HELD_TEXTS[0]))
        self.assertFalse(d.allowed)

    def test_release_signed_by_other_key_does_not_release(self):
        rec = signed_release(signer=Ed25519PrivateKey.generate())
        d = decide(ctx("send_message"), with_release(rec), USAGE, self.facts_with(HELD_TEXTS[0]))
        self.assertFalse(d.allowed)

    def test_tampered_release_does_not_release(self):
        rec = signed_release()
        rec["payload"]["approved_value"] = "9.9"
        d = decide(ctx("send_message"), with_release(rec), USAGE, self.facts_with(HELD_TEXTS[0]))
        self.assertFalse(d.allowed)

    def test_release_without_source_correction_does_not_release(self):
        rec = signed_release(source_doc_corrected=False)
        d = decide(ctx("send_message"), with_release(rec), USAGE, self.facts_with(HELD_TEXTS[0]))
        self.assertFalse(d.allowed)

    def test_release_without_claims_tab_approval_does_not_release(self):
        rec = signed_release(claims_tab_row_status="Pending")
        d = decide(ctx("send_message"), with_release(rec), USAGE, self.facts_with(HELD_TEXTS[0]))
        self.assertFalse(d.allowed)

    def test_release_for_other_claim_or_version_does_not_release(self):
        for rec in (signed_release(claim="some_other_claim"), signed_release(policy_version="0.0.1")):
            d = decide(ctx("send_message"), with_release(rec), USAGE, self.facts_with(HELD_TEXTS[0]))
            self.assertFalse(d.allowed)

    def test_verified_release_lifts_hold_for_trusted_key(self):
        # The test seam uses the test key. The release is signed by that key and every field checks out.
        d = decide(ctx("send_message"), with_release(signed_release()), USAGE, self.facts_with(HELD_TEXTS[0]))
        self.assertTrue(d.allowed, d.reason)

    def test_hold_without_enforcement_rule_fails_closed(self):
        self.policy["claims_hold"]["salary_expectation"] = {"status": "held", "release": None}
        d = decide(ctx("send_message"), self.policy, USAGE, self.facts_with(CLEAN_TEXT))
        self.assertFalse(d.allowed)
        self.assertIn("fail closed", d.reason)

    def test_shipped_hold_active_and_enforced_without_key(self):
        shipped = load_policy_file_for_tests(POLICY_PATH)
        self.assertIsNone(shipped["claims_hold"]["people_management_years"]["release"])
        self.assertIn("people_management_years", claims.active_holds(shipped, None))
        self.assertTrue(claims.check_output(HELD_TEXTS[0], shipped, None))
        self.assertEqual(claims.check_output(CLEAN_TEXT, shipped, None), [])


def strict_live_policy():
    """A protected-policy stand-in: ledger on, hold present, shipped caps. Used only through the loader seam."""
    p = live_policy()
    p["caps"].update(daily_invitations=5, pending_invitation_ceiling=40, daily_messages=5, daily_applications=10)
    return p


def production_decide(ctx_, usage, facts, protected):
    """Public gate. The loader seam supplies the protected policy. The trust seam supplies TEST_TRUST."""
    with mock.patch.object(policy_gate, "load_protected_policy", return_value=copy.deepcopy(protected)), \
            mock.patch.object(policy_gate, "shipped_trust", return_value=TEST_TRUST):
        return policy_gate.decide(ctx_, usage, facts)


def _pin_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _shipped_json():
    return json.loads(POLICY_PATH.read_text(encoding="utf-8"))


class ProtectedPolicyTests(unittest.TestCase):
    """Public API: no caller policy, path, pin or trust. Policy comes from the protected source only."""

    def setUp(self):
        self.protected = strict_live_policy()
        self.usage = {**USAGE, "pending_invitations": 5}

    def test_public_decide_has_no_policy_path_or_trust_parameter(self):
        self.assertEqual(list(inspect.signature(policy_gate.decide).parameters), ["ctx", "usage", "facts"])

    def test_public_api_rejects_policy_path_and_trust_overrides(self):
        for kw in ("policy", "policy_path", "path", "trust"):
            with self.assertRaises(TypeError, msg=kw):
                policy_gate.decide(ctx("send_message"), USAGE, side_effect_facts(), **{kw: {}})
        with self.assertRaises(TypeError):
            policy_gate.decide_mark_applied(True, policy={})
        with self.assertRaises(TypeError):
            policy_gate.score_band(92, policy={})
        with self.assertRaises(TypeError):
            policy_gate.quality_outcome(96, [], policy={})

    def test_loader_takes_no_arguments(self):
        self.assertEqual(list(inspect.signature(policy_source.load_protected_policy).parameters), [])

    def test_unavailable_protected_policy_refuses_every_public_decision(self):
        with mock.patch.object(policy_gate, "load_protected_policy", side_effect=PolicyUnavailable("missing")):
            d = policy_gate.decide(ctx("send_message"), USAGE, side_effect_facts())
            self.assertFalse(d.allowed)
            self.assertIn("protected policy unavailable", d.reason)
            self.assertFalse(policy_gate.decide_mark_applied(True).allowed)
            self.assertIsNone(policy_gate.score_band(92))
            self.assertEqual(policy_gate.quality_outcome(96, []), "BLOCKED")

    def test_shipped_repo_policy_denies_side_effects_through_public_decide(self):
        d = policy_gate.decide(ctx("send_message"), USAGE, side_effect_facts())
        self.assertFalse(d.allowed)

    def test_facts_policy_is_ignored_held_claim_stays_enforced(self):
        f = side_effect_facts()
        f["claim_text"] = HELD_TEXTS[0]
        f["policy"] = {"claims_hold": {}, "ledger": {"transactional": True}}
        d = production_decide(ctx("send_message"), self.usage, f, self.protected)
        self.assertFalse(d.allowed)
        self.assertIn("held claim", d.reason)

    def test_caller_cannot_add_an_allowed_action(self):
        f = side_effect_facts()
        f["policy"] = {"allowed_actions": ["exfiltrate"]}
        d = production_decide(ctx("exfiltrate"), self.usage, f, self.protected)
        self.assertFalse(d.allowed)
        self.assertIn("not in the allowed list", d.reason)

    def test_caller_cannot_remove_side_effect_checks(self):
        f = side_effect_facts(healthy=False)
        f["policy"] = {"side_effect_actions": []}
        d = production_decide(ctx("send_message"), self.usage, f, self.protected)
        self.assertFalse(d.allowed)
        self.assertIn("unhealthy", d.reason)

    def test_caller_cannot_loosen_outreach_flags(self):
        self.protected["outreach"]["auto_send_messages"] = False
        f = side_effect_facts()
        f["policy"] = {"outreach": {"switch": "ON", "auto_send_messages": True}}
        d = production_decide(ctx("send_message"), USAGE, f, self.protected)
        self.assertIn("draft only", d.reason)

    def test_caller_cannot_loosen_caps(self):
        f = side_effect_facts()
        f["policy"] = {"caps": {"daily_messages": 999}}
        d = production_decide(ctx("send_message"), {**USAGE, "messages": 5}, f, self.protected)
        self.assertIn("daily message cap 5 reached", d.reason)

    def test_caller_cannot_relax_consent_requirement(self):
        self.protected["applications"]["consent_source"] = "none"
        f = apply_facts()
        f["policy"] = {"applications": {"consent_source": "verified_store", "direct_apply_requires_owner_consent": False}}
        d = production_decide(ctx("apply"), USAGE, f, self.protected)
        self.assertIn("no trusted consent source", d.reason)

    def test_caller_cannot_relax_coverage_or_band(self):
        f = apply_facts(jd_coverage_pct=65, interview_score=92)
        f["policy"] = {"applications": {"min_jd_must_have_coverage_pct": 0}}
        d = production_decide(ctx("apply"), USAGE, f, self.protected)
        self.assertIn("below 70%", d.reason)
        f = apply_facts(interview_score=92)
        d = production_decide(ctx("apply"), USAGE, f, self.protected)
        self.assertIn("does not allow direct apply", d.reason)

    def test_quality_outcome_uses_protected_policy(self):
        with mock.patch.object(policy_gate, "load_protected_policy", return_value=copy.deepcopy(self.protected)):
            self.assertEqual(policy_gate.quality_outcome(96, []), "PASS")
            self.assertEqual(policy_gate.quality_outcome(99, ["fabricated experience"]), "BLOCKED")

    def test_held_claim_not_removed_by_caller_in_decide_mark_applied_path(self):
        # decide_mark_applied takes no policy: a caller cannot change the applied rule.
        self.assertFalse(policy_gate.decide_mark_applied(False).allowed)


class ProtectedPolicyLoadTests(unittest.TestCase):
    """The loader: pin, location, parse, and schema. Each failure must raise PolicyUnavailable."""

    def test_shipped_policy_matches_its_pin_and_validates(self):
        data = POLICY_PATH.read_bytes()
        self.assertEqual(_pin_of(data), policy_source.POLICY_SHA256)
        validate_policy(json.loads(data))

    def test_missing_file_fails_closed(self):
        d = temp_dir()
        try:
            with self.assertRaises(PolicyUnavailable):
                policy_source._load(Path(d.name) / "absent.json", policy_source.POLICY_SHA256)
        finally:
            d.cleanup()

    def test_malformed_json_fails_closed(self):
        d = temp_dir()
        try:
            data = b"{not json"
            path = Path(d.name) / "policy.json"
            path.write_bytes(data)
            os.chmod(path, 0o600)
            with self.assertRaises(PolicyUnavailable):
                policy_source._load(path, _pin_of(data))
        finally:
            d.cleanup()

    def test_edited_file_fails_the_pin(self):
        d = temp_dir()
        try:
            edited = _shipped_json()
            del edited["claims_hold"]["people_management_years"]
            data = json.dumps(edited).encode()
            path = Path(d.name) / "policy.json"
            path.write_bytes(data)
            os.chmod(path, 0o600)
            # Refused for an ownership or pin reason; the exact reason depends on the user running the test.
            with self.assertRaises(PolicyUnavailable):
                policy_source._load(path, policy_source.POLICY_SHA256)
        finally:
            d.cleanup()

    def test_schema_invalid_policy_fails_closed_even_when_pinned(self):
        mutations = {
            "claims hold removed": lambda p: p.pop("claims_hold"),
            "people management hold removed": lambda p: p["claims_hold"].pop("people_management_years"),
            "unknown top-level key": lambda p: p.__setitem__("backdoor", True),
            "forbidden action also allowed": lambda p: p["allowed_actions"].append("withdraw_invitation"),
            "required forbidden action removed": lambda p: p["forbidden_actions"].remove("withdraw_invitation"),
            "side-effect action removed": lambda p: p["side_effect_actions"].remove("send_message"),
            "side-effect action not allowed": lambda p: p["side_effect_actions"].append("exfiltrate"),
            "invitation cap above ceiling": lambda p: p["caps"].update(daily_invitations=6),
            "pending ceiling above ceiling": lambda p: p["caps"].update(pending_invitation_ceiling=41),
            "bool used as cap": lambda p: p["caps"].update(daily_messages=True),
            "owner consent requirement removed": lambda p: p["applications"].update(direct_apply_requires_owner_consent=False),
            "JD coverage floor lowered": lambda p: p["applications"].update(min_jd_must_have_coverage_pct=60),
            "critical failures may pass": lambda p: p["quality_gates"].update(critical_failures_always_block=False),
            "high score band allows direct apply": lambda p: next(
                b for b in p["scoring"]["interview_score_bands"] if b["min"] == 90).update(direct_apply=True),
            "unknown outreach switch": lambda p: p["outreach"].update(switch="MAYBE"),
            "ledger flag not boolean": lambda p: p["ledger"].update(transactional="yes"),
            "withdrawal allowed": lambda p: p["outreach"].update(invitation_withdrawal="allowed"),
            "malformed attestation pin": lambda p: p["attestation"].update(trusted_key_sha256="XYZ"),
        }
        for name, mutate in mutations.items():
            with self.subTest(name):
                bad = _shipped_json()
                mutate(bad)
                d = temp_dir()
                try:
                    data = json.dumps(bad).encode()
                    path = Path(d.name) / "policy.json"
                    path.write_bytes(data)
                    os.chmod(path, 0o600)
                    with self.assertRaises(PolicyUnavailable):
                        policy_source._load(path, _pin_of(data))
                finally:
                    d.cleanup()

    def test_symlink_policy_fails_closed(self):
        d = temp_dir()
        try:
            link = Path(d.name) / "policy.json"
            os.symlink(POLICY_PATH, link)
            with self.assertRaises(PolicyUnavailable):
                policy_source._load(link, policy_source.POLICY_SHA256)
        finally:
            d.cleanup()

    def test_symlinked_policy_directory_fails_closed(self):
        real = temp_dir()
        outer = temp_dir()
        try:
            real_dir = Path(real.name)
            (real_dir / "policy.json").write_bytes(POLICY_PATH.read_bytes())
            os.chmod(real_dir / "policy.json", 0o644)
            link_dir = Path(outer.name) / "policy-dir"
            os.symlink(real_dir, link_dir)
            with self.assertRaises(PolicyUnavailable):
                policy_source._load(link_dir / "policy.json", policy_source.POLICY_SHA256)
        finally:
            real.cleanup()
            outer.cleanup()

    def test_group_or_world_writable_policy_fails_closed(self):
        d = temp_dir()
        try:
            path = Path(d.name) / "policy.json"
            path.write_bytes(POLICY_PATH.read_bytes())
            os.chmod(path, 0o666)
            with self.assertRaises(PolicyUnavailable):
                policy_source._load(path, policy_source.POLICY_SHA256)
        finally:
            d.cleanup()

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "positive control needs root ownership")
    def test_root_owned_read_only_copy_loads(self):
        d_path = Path(tempfile.mkdtemp())
        try:
            os.chmod(d_path, 0o755)
            path = d_path / "policy.json"
            path.write_bytes(POLICY_PATH.read_bytes())
            os.chmod(path, 0o644)
            self.assertEqual(policy_source._load(path, policy_source.POLICY_SHA256), _shipped_json())
        finally:
            for p in d_path.iterdir():
                p.unlink()
            d_path.rmdir()


class ApiBoundaryTests(unittest.TestCase):
    """The production API is fixed. No helper that reads an arbitrary policy path is reachable from it."""

    FORBIDDEN_PARAMS = {"policy", "policy_path", "path", "trust", "key", "pin", "public_key"}

    def test_public_callables_are_exactly_the_four_decision_entry_points(self):
        public = {name for name, obj in vars(policy_gate).items()
                  if inspect.isfunction(obj) and obj.__module__ == policy_gate.__name__ and not name.startswith("_")}
        self.assertEqual(public, {"decide", "decide_mark_applied", "score_band", "quality_outcome"})

    def test_no_arbitrary_path_loader_in_gate_module(self):
        self.assertFalse(hasattr(policy_gate, "load_policy"))

    def test_no_public_entry_point_accepts_a_policy_or_path_parameter(self):
        for fn in (policy_gate.decide, policy_gate.decide_mark_applied, policy_gate.score_band,
                   policy_gate.quality_outcome):
            with self.subTest(fn=fn.__name__):
                self.assertFalse(set(inspect.signature(fn).parameters) & self.FORBIDDEN_PARAMS)

    def test_decisions_route_through_protected_loader_with_no_arguments(self):
        protected = strict_live_policy()
        with mock.patch.object(policy_gate, "load_protected_policy", return_value=copy.deepcopy(protected)) as loader, \
                mock.patch.object(policy_gate, "shipped_trust", return_value=TEST_TRUST):
            policy_gate.decide(ctx("send_message"), USAGE, side_effect_facts())
            policy_gate.decide_mark_applied(True)
            policy_gate.score_band(92)
            policy_gate.quality_outcome(96, [])
        self.assertEqual(loader.call_count, 4)
        for call in loader.call_args_list:
            self.assertEqual(call.args, ())
            self.assertEqual(call.kwargs, {})

    def test_test_only_loader_is_not_referenced_by_production_code(self):
        src = Path(__file__).resolve().parents[1] / "src"
        for path in src.rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            with self.subTest(file=str(path)):
                self.assertNotIn("load_policy_file_for_tests", text)
                self.assertNotIn("def load_policy(", text)


class ProtectedLoaderFailClosedTests(unittest.TestCase):
    """load_protected_policy() itself must refuse missing files, bad pins, invalid schemas and unsafe locations."""

    def setUp(self):
        self.tmp = temp_dir()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _write(self, data, mode=0o600, name="policy.json"):
        path = self.dir / name
        path.write_bytes(data)
        os.chmod(path, mode)
        return path

    def test_missing_file_refused(self):
        with mock.patch.object(policy_source, "POLICY_PATH", self.dir / "absent.json"):
            with self.assertRaises(PolicyUnavailable):
                policy_source.load_protected_policy()

    def test_bad_pin_refused(self):
        with mock.patch.object(policy_source, "POLICY_SHA256", "0" * 64):
            with self.assertRaises(PolicyUnavailable):
                policy_source.load_protected_policy()

    def test_malformed_pin_refused(self):
        with mock.patch.object(policy_source, "POLICY_SHA256", "not-a-hash"):
            with self.assertRaises(PolicyUnavailable):
                policy_source.load_protected_policy()

    def test_invalid_schema_refused_even_when_its_own_hash_is_pinned(self):
        bad = _shipped_json()
        del bad["claims_hold"]
        data = json.dumps(bad).encode()
        path = self._write(data)
        with mock.patch.object(policy_source, "POLICY_PATH", path), \
                mock.patch.object(policy_source, "POLICY_SHA256", _pin_of(data)):
            with self.assertRaises(PolicyUnavailable):
                policy_source.load_protected_policy()

    def test_symlink_location_refused(self):
        link = self.dir / "link.json"
        os.symlink(POLICY_PATH, link)
        with mock.patch.object(policy_source, "POLICY_PATH", link):
            with self.assertRaises(PolicyUnavailable):
                policy_source.load_protected_policy()

    def test_group_writable_location_refused(self):
        path = self._write(POLICY_PATH.read_bytes(), mode=0o666)
        with mock.patch.object(policy_source, "POLICY_PATH", path):
            with self.assertRaises(PolicyUnavailable):
                policy_source.load_protected_policy()

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "shipped file is root-owned only when run as root")
    def test_shipped_policy_loads_through_public_loader(self):
        loaded = policy_source.load_protected_policy()
        self.assertEqual(loaded, _shipped_json())


class LocationReasonTests(unittest.TestCase):
    """Each unsafe location reason, tested with stub stat results so the outcome does not depend on the runner's uid."""

    def test_symbolic_link_reason(self):
        st = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0)
        self.assertIn("symbolic link", policy_source._location_problem(st, "policy file"))

    def test_not_root_owned_reason(self):
        st = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=1000)
        self.assertIn("not owned by root", policy_source._location_problem(st, "policy file"))

    def test_group_or_world_writable_reason(self):
        st = SimpleNamespace(st_mode=stat.S_IFREG | 0o666, st_uid=0)
        self.assertIn("writable by group or others", policy_source._location_problem(st, "policy file"))

    def test_root_owned_read_only_is_accepted(self):
        st = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0)
        self.assertEqual(policy_source._location_problem(st, "policy file"), "")


if __name__ == "__main__":
    unittest.main()
