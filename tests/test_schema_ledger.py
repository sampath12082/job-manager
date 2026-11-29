import tempfile
import unittest
from pathlib import Path

from jobmgr.ledger import Ledger
from jobmgr.schema import assert_headers_match, validate_row

HEADERS = ["Date", "Company", "Job Title", "Status", "Interview Score", "Match %", "Industry"]


class SchemaTests(unittest.TestCase):
    def test_empty_headers_fail_closed(self):
        self.assertTrue(validate_row({"Date": "x"}, []))

    def test_unknown_column_rejected(self):
        errs = validate_row({"Date": "x", "Rogue": "y"}, HEADERS)
        self.assertTrue(any("unknown" in e for e in errs))

    def test_optional_columns_may_be_absent_or_empty(self):
        self.assertEqual(validate_row({"Date": "x", "Company": "Acme"}, HEADERS), [])

    def test_required_columns_enforced(self):
        errs = validate_row({"Date": "x", "Company": ""}, HEADERS, required=("Company", "Job Title"))
        self.assertTrue(any("Company" in e for e in errs))
        self.assertTrue(any("Job Title" in e for e in errs))

    def test_required_column_missing_from_headers_fails(self):
        self.assertTrue(validate_row({}, HEADERS, required=("Nope",)))

    def test_header_drift_raises(self):
        with self.assertRaises(ValueError):
            assert_headers_match(["Date", "Company"], HEADERS)


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.ledger = Ledger(Path(self.dir.name) / "ledger.jsonl", max_retries=2, lock_timeout=0.5)

    def tearDown(self):
        self.dir.cleanup()

    def test_intent_then_verify(self):
        self.ledger.intend("apply-1", "RUN-1")
        self.ledger.verify("apply-1", "RUN-1", "portal confirmation id 998877")
        self.assertEqual(self.ledger.state_of("apply-1"), "VERIFIED")

    def test_duplicate_intent_blocked(self):
        self.ledger.intend("apply-1", "RUN-1")
        with self.assertRaises(ValueError):
            self.ledger.intend("apply-1", "RUN-2")

    def test_verify_requires_evidence(self):
        self.ledger.intend("apply-2", "RUN-1")
        with self.assertRaises(ValueError):
            self.ledger.verify("apply-2", "RUN-1", "")

    def test_verified_is_terminal(self):
        self.ledger.intend("apply-3", "RUN-1")
        self.ledger.verify("apply-3", "RUN-1", "conf-1")
        with self.assertRaises(ValueError):
            self.ledger.fail("apply-3", "RUN-1", "late failure")

    def test_unknown_outcome_blocks_retry_until_reconciled(self):
        self.ledger.intend("submit-4", "RUN-1")
        self.ledger.mark_unknown("submit-4", "RUN-1", "timeout after submit click")
        with self.assertRaises(ValueError):
            self.ledger.intend("submit-4", "RUN-2")
        self.ledger.verify("submit-4", "RUN-2", "portal shows application id 4455")
        self.assertEqual(self.ledger.state_of("submit-4"), "VERIFIED")

    def test_unknown_outcome_needs_evidence_to_reconcile(self):
        self.ledger.intend("submit-5", "RUN-1")
        self.ledger.mark_unknown("submit-5", "RUN-1", "timeout")
        with self.assertRaises(ValueError):
            self.ledger.fail("submit-5", "RUN-2", "")

    def test_retry_after_failure_limited(self):
        self.ledger.intend("apply-6", "RUN-1")
        self.ledger.fail("apply-6", "RUN-1", "form error")
        self.ledger.intend("apply-6", "RUN-2")
        self.ledger.fail("apply-6", "RUN-2", "form error")
        self.ledger.intend("apply-6", "RUN-3")
        self.ledger.fail("apply-6", "RUN-3", "form error")
        with self.assertRaises(ValueError):
            self.ledger.intend("apply-6", "RUN-4")

    def test_lock_held_by_another_run_times_out(self):
        self.ledger.lock_path.write_text("held")
        with self.assertRaises(TimeoutError):
            self.ledger.intend("apply-7", "RUN-1")


if __name__ == "__main__":
    unittest.main()
