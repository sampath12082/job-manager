"""Validator and row checks against the live capture and the contract.

The live capture (tests/fixtures/live_capture_applications_headers.json) records the source,
range and time of the read. Re-capture it before relying on it; the schema check flags
anything that is stale.
"""
import unittest

from jobmgr.schema import assert_headers_match, validate_row

from helpers import expected_headers, live_capture

REQUIRED = ("Date", "Company", "Job Title", "Job Link", "Status")


class LiveHeaderTests(unittest.TestCase):
    def setUp(self):
        self.live = live_capture()["headers"]
        self.expected = expected_headers()

    def test_capture_has_25_columns_in_contract_order(self):
        self.assertEqual(len(self.live), 25)
        assert_headers_match(self.live, self.expected)

    def test_drift_raises(self):
        with self.assertRaises(ValueError):
            assert_headers_match(self.live[:-1], self.expected)

    def test_new_application_row_validates(self):
        row = {h: "" for h in self.live}
        row.update({"Date": "2026-11-29 15:00", "Company": "Example Co", "Job Title": "Senior Engineering Manager",
                    "Job Link": "https://example.com/job/1", "Status": "Skipped"})
        self.assertEqual(validate_row(row, self.live, required=REQUIRED), [])

    def test_row_with_unknown_column_rejected(self):
        row = {h: "" for h in self.live}
        row["Old Column"] = "x"
        self.assertTrue(validate_row(row, self.live))

    def test_missing_required_value_rejected(self):
        row = {h: "" for h in self.live}
        self.assertTrue(any("Company" in e for e in validate_row(row, self.live, required=REQUIRED)))


if __name__ == "__main__":
    unittest.main()
