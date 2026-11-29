import unittest

from jobmgr.consent import ConsentStore, VerifiedConsent
from jobmgr.transactional_ledger import ConflictError

from helpers import sqlite_connector, temp_dir

OWNER = "Sampath Kumar Asealu"


class ConsentStoreTests(unittest.TestCase):
    def setUp(self):
        self.dir = temp_dir()
        self.store = ConsentStore(sqlite_connector(self.dir.name), approved_grantors=[OWNER], scope="apply")
        self.store.install()

    def tearDown(self):
        self.dir.cleanup()

    def test_grant_then_lookup_inside_window(self):
        self.store.grant("linkedin:abc", OWNER, "2026-11-01", "2026-12-31", "owner_message:chat-1")
        c = self.store.lookup("linkedin:abc", "2026-11-29")
        self.assertIsInstance(c, VerifiedConsent)
        self.assertTrue(c.is_issued())
        self.assertEqual(c.evidence_ref, "owner_message:chat-1")

    def test_lookup_refuses_other_application(self):
        self.store.grant("linkedin:abc", OWNER, "2026-11-01", "2026-12-31", "owner_message:chat-1")
        self.assertIsNone(self.store.lookup("linkedin:other", "2026-11-29"))

    def test_lookup_refuses_expired_and_not_yet_valid(self):
        self.store.grant("a:1", OWNER, "2026-11-01", "2026-11-20", "owner_message:chat-2")
        self.assertIsNone(self.store.lookup("a:1", "2026-11-29"))
        self.store.grant("a:2", OWNER, "2026-12-01", "2026-12-31", "owner_message:chat-3")
        self.assertIsNone(self.store.lookup("a:2", "2026-11-29"))

    def test_lookup_without_date_fails_closed(self):
        self.store.grant("a:3", OWNER, "2026-11-01", "2026-12-31", "owner_message:chat-4")
        self.assertIsNone(self.store.lookup("a:3", None))

    def test_unapproved_grantor_refused(self):
        with self.assertRaises(ConflictError):
            self.store.grant("a:4", "Someone Else", "2026-11-01", "2026-12-31", "owner_message:chat-5")

    def test_grant_needs_owner_message_evidence(self):
        for bad in ("screenshot:x", "owner_message:", "sent"):
            with self.assertRaises(ValueError):
                self.store.grant("a:5", OWNER, "2026-11-01", "2026-12-31", bad)

    def test_grant_rejects_inverted_dates(self):
        with self.assertRaises(ValueError):
            self.store.grant("a:6", OWNER, "2026-12-31", "2026-11-01", "owner_message:chat-6")

    def test_duplicate_grant_refused(self):
        self.store.grant("a:7", OWNER, "2026-11-01", "2026-12-31", "owner_message:chat-7")
        with self.assertRaises(ConflictError):
            self.store.grant("a:7", OWNER, "2026-11-01", "2026-12-31", "owner_message:chat-8")

    def test_constructed_consent_is_not_issued(self):
        forged = VerifiedConsent("a:1", "apply", OWNER, "2026-11-01", "2026-12-31", "owner_message:x")
        self.assertFalse(forged.is_issued())


if __name__ == "__main__":
    unittest.main()
