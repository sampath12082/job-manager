import unittest

from jobmgr.schema_check import attestation_ok, compare

from helpers import expected_headers, live_capture


class SchemaCheckTests(unittest.TestCase):
    def setUp(self):
        self.expected = expected_headers()
        self.live = live_capture()["headers"]

    def test_live_capture_matches_contract(self):
        r = compare(self.live, self.expected, "2026-11-29 19:20", "test")
        self.assertEqual(r.status, "match", r.diagnostics)

    def test_missing_column_diagnosed(self):
        r = compare([h for h in self.live if h != "Industry"], self.expected, "2026-11-29 19:20")
        self.assertEqual(r.status, "drift")
        self.assertIn("missing column: 'Industry'", r.diagnostics)

    def test_renamed_column_diagnosed_as_missing_and_unexpected(self):
        renamed = ["Submission Evidence" if h.startswith("Submission Evidence") else h for h in self.live]
        r = compare(renamed, self.expected, "2026-11-29 19:20")
        self.assertEqual(r.status, "drift")
        self.assertTrue(any("unexpected column: 'Submission Evidence'" in d for d in r.diagnostics))

    def test_reordered_columns_diagnosed(self):
        swapped = list(self.live)
        swapped[0], swapped[1] = swapped[1], swapped[0]
        r = compare(swapped, self.expected, "2026-11-29 19:20")
        self.assertEqual(r.status, "drift")
        self.assertTrue(any("order changed" in d for d in r.diagnostics))

    def test_empty_read_is_drift(self):
        r = compare([], self.expected, "2026-11-29 19:20")
        self.assertEqual(r.status, "drift")

    def test_extra_column_at_end_is_drift(self):
        r = compare(self.live + ["New Column"], self.expected, "2026-11-29 19:20")
        self.assertIn("unexpected column: 'New Column'", r.diagnostics)

    def test_attestation_requires_recent_match(self):
        r = compare(self.live, self.expected, "2026-11-29 19:20")
        self.assertIsNone(attestation_ok(r, "2026-11-29 19:30"))
        self.assertIn("stale", attestation_ok(r, "2026-11-30 09:00"))
        self.assertIn("missing", attestation_ok(compare(self.live, self.expected, None), "2026-11-29 19:30"))

    def test_attestation_refuses_drift(self):
        r = compare(self.live[:-1], self.expected, "2026-11-29 19:20")
        self.assertIn("schema drift", attestation_ok(r, "2026-11-29 19:30"))


if __name__ == "__main__":
    unittest.main()
