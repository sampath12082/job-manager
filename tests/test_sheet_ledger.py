import unittest

from jobmgr.sheet_ledger import TRANSACTIONAL, ConflictError, SheetLedger, valid_evidence


class FakeTab:
    """Stands in for the Ledger tab: append-only list of rows in sheet order."""

    def __init__(self):
        self.rows = []

    def append(self, row):
        self.rows.append(dict(row))

    def read(self):
        return [dict(r) for r in self.rows]


def ledger_for(tab, max_retries=2):
    return SheetLedger(tab.append, tab.read, max_retries=max_retries)


class EvidenceTests(unittest.TestCase):
    def test_typed_evidence_accepted(self):
        self.assertTrue(valid_evidence("portal_confirmation:naukri-998877"))
        self.assertTrue(valid_evidence("gmail_thread:19c3a0f2e1"))
        self.assertTrue(valid_evidence("sent_list:row-3"))

    def test_untyped_or_unknown_kind_rejected(self):
        for bad in ("", "sent", "invite sent", "guess:xyz", "portal_confirmation:", "portal_confirmation"):
            self.assertFalse(valid_evidence(bad), bad)


class SheetLedgerTests(unittest.TestCase):
    def setUp(self):
        self.tab = FakeTab()
        self.ledger = ledger_for(self.tab)

    def test_sheet_ledger_declared_not_transactional(self):
        self.assertFalse(TRANSACTIONAL)

    def test_single_run_intend_then_verify(self):
        self.ledger.intend("invite-1", "RUN-A")
        self.ledger.verify("invite-1", "RUN-A", "sent_list:row-3")
        self.assertEqual(self.ledger.state_and_owner("invite-1")[0], "VERIFIED")

    def test_second_run_blocked_after_first_intent(self):
        self.ledger.intend("invite-1", "RUN-A")
        with self.assertRaises(ConflictError):
            self.ledger.intend("invite-1", "RUN-B")

    def test_order_on_read_back_decides_owner(self):
        # Both rows present when the check runs. This tests the rule only,
        # not safety under concurrency (see sheet_ledger docstring).
        tab = FakeTab()
        tab.append({"action_id": "invite-2", "run_id": "RUN-A", "state": "INTENDED", "evidence": "", "at_utc": ""})
        tab.append({"action_id": "invite-2", "run_id": "RUN-B", "state": "INTENDED", "evidence": "", "at_utc": ""})
        ledger = ledger_for(tab)
        self.assertEqual(ledger.state_and_owner("invite-2")[1], "RUN-A")
        with self.assertRaises(ConflictError):
            ledger.verify("invite-2", "RUN-B", "portal_confirmation:x1")
        ledger.verify("invite-2", "RUN-A", "portal_confirmation:x1")
        self.assertEqual(ledger.state_and_owner("invite-2")[0], "VERIFIED")

    def test_loser_at_intend_raises_conflict(self):
        tab = FakeTab()
        tab.append({"action_id": "x", "run_id": "RUN-A", "state": "INTENDED", "evidence": "", "at_utc": ""})
        with self.assertRaises(ConflictError):
            ledger_for(tab).intend("x", "RUN-B")

    def test_untyped_evidence_rejected_on_every_terminal_write(self):
        self.ledger.intend("apply-1", "RUN-A")
        with self.assertRaises(ValueError):
            self.ledger.verify("apply-1", "RUN-A", "sent")
        with self.assertRaises(ValueError):
            self.ledger.fail("apply-1", "RUN-A", "")
        with self.assertRaises(ValueError):
            self.ledger.mark_unknown("apply-1", "RUN-A", "timeout")

    def test_failed_then_retry_by_new_run(self):
        self.ledger.intend("apply-3", "RUN-A")
        self.ledger.fail("apply-3", "RUN-A", "screenshot:form-error-1")
        self.ledger.intend("apply-3", "RUN-B")
        self.ledger.verify("apply-3", "RUN-B", "naukri_history:app-5521")
        self.assertEqual(self.ledger.state_and_owner("apply-3")[0], "VERIFIED")

    def test_retry_limit_enforced(self):
        for run in ("RUN-1", "RUN-2", "RUN-3"):
            self.ledger.intend("apply-4", run)
            self.ledger.fail("apply-4", run, "screenshot:error-1")
        with self.assertRaises(ConflictError):
            self.ledger.intend("apply-4", "RUN-4")

    def test_unknown_outcome_reconciled_with_typed_evidence(self):
        self.ledger.intend("submit-5", "RUN-A")
        self.ledger.mark_unknown("submit-5", "RUN-A", "screenshot:timeout-after-click")
        with self.assertRaises(ConflictError):
            self.ledger.intend("submit-5", "RUN-B")
        self.ledger.verify("submit-5", "RUN-B", "portal_confirmation:app-4455")
        self.assertEqual(self.ledger.state_and_owner("submit-5")[0], "VERIFIED")

    def test_verified_is_terminal(self):
        self.ledger.intend("invite-7", "RUN-A")
        self.ledger.verify("invite-7", "RUN-A", "sent_list:row-9")
        with self.assertRaises(ConflictError):
            self.ledger.fail("invite-7", "RUN-A", "screenshot:late")


if __name__ == "__main__":
    unittest.main()
