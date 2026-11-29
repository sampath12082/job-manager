"""Checks the validator against the Applications headers captured from the live sheet
(Job_Tracker, Applications!A1:Y1, read on 29 Nov 2026). The fixture is that capture.
If the live sheet changes, re-capture the fixture and this test will show the drift."""
import json
import unittest
from pathlib import Path

from jobmgr.schema import assert_headers_match, validate_row

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "applications_headers.json"
LIVE_HEADERS = json.loads(FIXTURE.read_text(encoding="utf-8"))
REQUIRED_FOR_NEW_APPLICATION = ("Date", "Company", "Job Title", "Job Link", "Status")


class LiveHeaderTests(unittest.TestCase):
    def test_fixture_has_25_columns_a_to_y(self):
        self.assertEqual(len(LIVE_HEADERS), 25)
        self.assertEqual(LIVE_HEADERS[0], "Date")
        self.assertEqual(LIVE_HEADERS[-1], "Industry")

    def test_drift_detected(self):
        with self.assertRaises(ValueError):
            assert_headers_match(LIVE_HEADERS[:-1], LIVE_HEADERS)

    def test_new_application_row_validates_against_live_headers(self):
        row = {h: "" for h in LIVE_HEADERS}
        row.update({"Date": "2026-11-29 15:00", "Company": "Example Co", "Job Title": "Senior Engineering Manager",
                    "Job Link": "https://example.com/job/1", "Status": "Skipped"})
        self.assertEqual(validate_row(row, LIVE_HEADERS, required=REQUIRED_FOR_NEW_APPLICATION), [])

    def test_row_with_unknown_column_is_rejected(self):
        row = {h: "" for h in LIVE_HEADERS}
        row["Old Column"] = "x"
        self.assertTrue(validate_row(row, LIVE_HEADERS))

    def test_missing_required_value_is_rejected(self):
        row = {h: "" for h in LIVE_HEADERS}
        errs = validate_row(row, LIVE_HEADERS, required=REQUIRED_FOR_NEW_APPLICATION)
        self.assertTrue(any("Company" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
