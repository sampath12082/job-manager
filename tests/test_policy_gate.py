import json
import tempfile
import unittest
from pathlib import Path

from jobmgr.contracts import ActionContext
from jobmgr.policy_gate import decide, decide_mark_applied, load_policy

POLICY_PATH = Path(__file__).resolve().parents[1] / "policy" / "policy.v1.json"


def ctx(action_type, target="linkedin:abc"):
    return ActionContext("RUN-2026-11-29-0720", "linkedin-invite", f"a-{action_type}-1", action_type, target)


class PolicyGateTests(unittest.TestCase):
    def setUp(self):
        self.policy = load_policy(POLICY_PATH)
        # Caps are not yet set from the Strategy tab, so set test values here only.
        self.policy["caps"].update(daily_invitations=20, pending_invitation_ceiling=200,
                                   daily_messages=10, daily_applications=10)

    def test_unconfigured_cap_fails_closed(self):
        p = load_policy(POLICY_PATH)  # caps are null in the shipped policy
        d = decide(ctx("send_invitation"), p, {})
        self.assertFalse(d.allowed)
        self.assertIn("fail closed", d.reason)

    def test_withdrawal_is_always_forbidden(self):
        d = decide(ctx("withdraw_invitation"), self.policy, {})
        self.assertFalse(d.allowed)

    def test_sent_invitation_cannot_be_edited_or_resent(self):
        self.assertFalse(decide(ctx("edit_sent_invitation"), self.policy, {}).allowed)
        self.assertFalse(decide(ctx("resend_sent_invitation"), self.policy, {}).allowed)

    def test_invitation_allowed_under_caps(self):
        d = decide(ctx("send_invitation"), self.policy, {"invitations": 5, "pending_invitations": 50})
        self.assertTrue(d.allowed)

    def test_daily_invitation_cap_blocks(self):
        d = decide(ctx("send_invitation"), self.policy, {"invitations": 20})
        self.assertFalse(d.allowed)
        self.assertIn("daily invitation cap", d.reason)

    def test_pending_ceiling_blocks(self):
        d = decide(ctx("send_invitation"), self.policy, {"pending_invitations": 200})
        self.assertFalse(d.allowed)
        self.assertIn("pending invitation ceiling", d.reason)

    def test_outreach_switch_off_blocks_messages(self):
        self.policy["outreach"]["switch"] = "OFF"
        self.assertFalse(decide(ctx("send_message"), self.policy, {}).allowed)

    def test_unknown_action_fails_closed(self):
        self.assertFalse(decide(ctx("delete_everything"), self.policy, {}).allowed)

    def test_applied_needs_portal_confirmation(self):
        self.assertFalse(decide_mark_applied(False, self.policy).allowed)
        self.assertTrue(decide_mark_applied(True, self.policy).allowed)


class ContractTests(unittest.TestCase):
    def test_bad_ids_rejected(self):
        with self.assertRaises(ValueError):
            ActionContext("", "t", "a", "apply", "x")
        with self.assertRaises(ValueError):
            ActionContext("RUN 1", "t", "a", "apply", "x")


if __name__ == "__main__":
    unittest.main()
