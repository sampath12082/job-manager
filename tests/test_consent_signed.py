import base64
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from jobmgr.consent import ConsentStore, grant_payload
from jobmgr.transactional_ledger import ConflictError

from helpers import sqlite_connector, temp_dir

OWNER_NAME = "Sampath Kumar Asealu"
OWNER_KEY = Ed25519PrivateKey.generate()
ATTACKER_KEY = Ed25519PrivateKey.generate()


def owner_sig(app="linkedin:abc", grantor=OWNER_NAME, granted="2026-11-01", expires="2026-12-31", key=OWNER_KEY):
    payload = grant_payload(app, "apply", grantor, granted, expires)
    return base64.b64encode(key.sign(payload)).decode("ascii")


class SignedConsentTests(unittest.TestCase):
    def setUp(self):
        self.dir = temp_dir()
        self.store = ConsentStore(sqlite_connector(self.dir.name), approved_grantors=[OWNER_NAME],
                                  scope="apply", owner_public_key=OWNER_KEY.public_key())
        self.store.install()

    def tearDown(self):
        self.dir.cleanup()

    def test_owner_signed_grant_is_recorded_and_looked_up(self):
        self.store.grant_signed("linkedin:abc", OWNER_NAME, "2026-11-01", "2026-12-31", owner_sig())
        c = self.store.lookup("linkedin:abc", "2026-11-29")
        self.assertIsNotNone(c)
        self.assertTrue(c.evidence_ref.startswith("owner_message:signed:"))

    def test_signature_by_other_key_refused(self):
        with self.assertRaises(ConflictError):
            self.store.grant_signed("linkedin:abc", OWNER_NAME, "2026-11-01", "2026-12-31",
                                    owner_sig(key=ATTACKER_KEY))
        self.assertIsNone(self.store.lookup("linkedin:abc", "2026-11-29"))

    def test_signature_for_other_application_refused(self):
        sig = owner_sig(app="linkedin:abc")
        with self.assertRaises(ConflictError):
            self.store.grant_signed("linkedin:xyz", OWNER_NAME, "2026-11-01", "2026-12-31", sig)

    def test_changed_dates_break_signature(self):
        sig = owner_sig(expires="2026-12-31")
        with self.assertRaises(ConflictError):
            self.store.grant_signed("linkedin:abc", OWNER_NAME, "2026-11-01", "2027-12-31", sig)

    def test_unsigned_grant_refused_when_owner_key_configured(self):
        with self.assertRaises(ConflictError):
            self.store.grant("linkedin:abc", OWNER_NAME, "2026-11-01", "2026-12-31", "owner_message:chat-1")

    def test_garbage_signature_refused(self):
        with self.assertRaises(ConflictError):
            self.store.grant_signed("linkedin:abc", OWNER_NAME, "2026-11-01", "2026-12-31", "not-base64!!")

    def test_signed_grants_unavailable_without_owner_key(self):
        d = temp_dir()
        store = ConsentStore(sqlite_connector(d.name), approved_grantors=[OWNER_NAME], scope="apply")
        store.install()
        with self.assertRaises(ConflictError):
            store.grant_signed("linkedin:abc", OWNER_NAME, "2026-11-01", "2026-12-31", owner_sig())
        d.cleanup()


if __name__ == "__main__":
    unittest.main()
