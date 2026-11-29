import unittest

from jobmgr.sheet_ledger import ConflictError, SheetLedger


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


class SheetLedgerTests(unittest.TestCase):
    def setUp(self):
        self.tab = FakeTab()
        self.ledger = ledger_for(self.tab)

    def test_single_run_intend_then_verify(self):
        self.ledger.intend("invite-1", "RUN-A")
        self.ledger.verify("invite-1", "RUN-A", "invite sent, Sent list row 3")
        self.assertEqual(self.ledger.state_and_owner("invite-1")[0], "VERIFIED")

    def test_second_run_is_blocked_after_first_intent(self):
        self.ledger.intend("invite-1", "RUN-A")
        with self.assertRaises(ConflictError):
            self.ledger.intend("invite-1", "RUN-B")

    def test_race_first_row_wins(self):
        # Both runs append before either reads back.
        tab = FakeTab()
        tab.append({"action_id": "invite-2", "run_id": "RUN-A", "state": "INTENDED", "evidence": "", "at_utc": ""})
        tab.append({"action_id": "invite-2", "run_id": "RUN-B", "state": "INTENDED", "evidence": "", "at_utc": ""})
        ledger = ledger_for(tab)
        _, owner = ledger.state_and_owner("invite-2")
        self.assertEqual(owner, "RUN-A")
        with self.assertRaises(ConflictError):
            ledger.verify("invite-2", "RUN-B", "should not be allowed")
        ledger.verify("invite-2", "RUN-A", "confirmation 77")
        self.assertEqual(ledger.state_and_owner("invite-2")[0], "VERIFIED")

    def test_loser_racing_at_intend_raises_conflict(self):
        # Simulate: RUN-A's row already sits above RUN-B's when B reads back.
        tab = FakeTab()
        tab.append({"action_id": "x", "run_id": "RUN-A", "state": "INTENDED", "evidence": "", "at_utc": ""})
        ledger = ledger_for(tab)
        with self.assertRaises(ConflictError):
            ledger.intend("x", "RUN-B")

    def test_failed_then_retry_by_new_run(self):
        self.ledger.intend("apply-3", "RUN-A")
        self.ledger.fail("apply-3", "RUN-A", "form validation error")
        self.ledger.intend("apply-3", "RUN-B")
        self.ledger.verify("apply-3", "RUN-B", "Naukri application history row")
        self.assertEqual(self.ledger.state_and_owner("apply-3")[0], "VERIFIED")

    def test_retry_limit_enforced(self):
        for run in ("RUN-1", "RUN-2", "RUN-3"):
            self.ledger.intend("apply-4", run)
            self.ledger.fail("apply-4", run, "error")
        with self.assertRaises(ConflictError):
            self.ledger.intend("apply-4", "RUN-4")

    def test_unknown_outcome_reconciled_by_evidence(self):
        self.ledger.intend("submit-5", "RUN-A")
        self.ledger.mark_unknown("submit-5", "RUN-A", "timeout after click")
        with self.assertRaises(ConflictError):
            self.ledger.intend("submit-5", "RUN-B")
        with self.assertRaises(ValueError):
            self.ledger.verify("submit-5", "RUN-B", "")
        self.ledger.verify("submit-5", "RUN-B", "application id 4455 on portal")
        self.assertEqual(self.ledger.state_and_owner("submit-5")[0], "VERIFIED")

    def test_verify_requires_evidence(self):
        self.ledger.intend("apply-6", "RUN-A")
        with self.assertRaises(ValueError):
            self.ledger.verify("apply-6", "RUN-A", "")

    def test_only_one_owner_after_all_writes(self):
        self.ledger.intend("invite-7", "RUN-A")
        self.ledger.verify("invite-7", "RUN-A", "sent")
        with self.assertRaises(ConflictError):
            self.ledger.fail("invite-7", "RUN-A", "late")


if __name__ == "__main__":
    unittest.main()
