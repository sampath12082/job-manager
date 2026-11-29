import tempfile
import unittest
from pathlib import Path

from jobmgr.ledger import Ledger
from jobmgr.schema import assert_headers_match, validate_row

HEADERS = ["Date", "Company", "Job Title", "Status", "Interview Score", "Match %", "Industry"]


class SchemaTests(unittest.TestCase):
    def test_empty_headers_fail_closed(self):
        self.assertTrue(validate_row({"Date": "x"}, []))

    def test_missing_and_extra_columns_reported(self):
        errs = validate_row({"Date": "x", "Rogue": "y"}, HEADERS)
        self.assertTrue(any("missing" in e for e in errs))
        self.assertTrue(any("unknown" in e for e in errs))

    def test_complete_row_passes(self):
        row = {h: "v" for h in HEADERS}
        self.assertEqual(validate_row(row, HEADERS), [])

    def test_header_drift_raises(self):
        with self.assertRaises(ValueError):
            assert_headers_match(["Date", "Company"], HEADERS)


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.ledger = Ledger(Path(self.dir.name) / "ledger.jsonl")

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

    def test_unknown_outcome_is_recorded_not_retried_blindly(self):
        self.ledger.intend("submit-3", "RUN-1")
        self.ledger.mark_unknown("submit-3", "RUN-1", "timeout after submit click")
        self.assertEqual(self.ledger.state_of("submit-3"), "OUTCOME_UNKNOWN")
        with self.assertRaises(ValueError):
            self.ledger.intend("submit-3", "RUN-2")


if __name__ == "__main__":
    unittest.main()
