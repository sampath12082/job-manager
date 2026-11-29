import copy
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from jobmgr import attestation as att

from helpers import live_schema_report

KEY = Ed25519PrivateKey.generate()
OTHER = Ed25519PrivateKey.generate()
RUN = "RUN-2026-11-29-1930"
VER = "1.4.0"
NOW = "2026-11-29 19:30"


def signed(body=None, run=RUN, version=VER, issued=NOW, key=KEY):
    return att.sign(key, "ledger", run, version, issued, body if body is not None else {"healthy": True})


class AttestationTests(unittest.TestCase):
    def check(self, a, **kw):
        args = dict(component="ledger", run_id=RUN, policy_version=VER, now_iso=NOW)
        args.update(kw)
        return att.verify(KEY.public_key(), a, **args)

    def test_valid_attestation_accepted(self):
        ok, reason, body = self.check(signed())
        self.assertTrue(ok, reason)
        self.assertEqual(body, {"healthy": True})

    def test_altered_body_is_forged(self):
        a = signed({"healthy": False})
        a["payload"]["body"]["healthy"] = True
        ok, reason, _ = self.check(a)
        self.assertFalse(ok)
        self.assertIn("forged or altered", reason)

    def test_signed_by_other_key_refused(self):
        ok, reason, _ = self.check(signed(key=OTHER))
        self.assertFalse(ok)
        self.assertIn("signature", reason)

    def test_wrong_run_id_refused(self):
        ok, reason, _ = self.check(signed(run="RUN-OTHER"))
        self.assertFalse(ok)
        self.assertIn("run_id", reason)

    def test_wrong_policy_version_refused(self):
        ok, reason, _ = self.check(signed(version="1.3.0"))
        self.assertFalse(ok)
        self.assertIn("policy_version", reason)

    def test_stale_attestation_refused(self):
        ok, reason, _ = self.check(signed(issued="2026-11-29 18:00"))
        self.assertFalse(ok)
        self.assertIn("stale", reason)

    def test_future_attestation_refused(self):
        ok, reason, _ = self.check(signed(issued="2026-11-29 20:30"))
        self.assertFalse(ok)
        self.assertIn("future", reason)

    def test_wrong_component_refused(self):
        ok, reason, _ = self.check(signed(), component="schema")
        self.assertFalse(ok)
        self.assertIn("expected 'schema'", reason)

    def test_plain_dict_refused(self):
        ok, _, _ = self.check({"healthy": True})
        self.assertFalse(ok)

    def test_malformed_inputs_fail_closed(self):
        for bad in (None, "x", {"payload": "p", "signature": "s"}, {"payload": {}, "signature": "!!"}):
            ok, _, _ = self.check(bad)
            self.assertFalse(ok, repr(bad))

    def test_tampered_timestamp_breaks_signature(self):
        a = copy.deepcopy(signed(issued="2026-11-29 18:00"))
        a["payload"]["issued_at"] = "2026-11-29 19:29"
        ok, reason, _ = self.check(a)
        self.assertFalse(ok)
        self.assertIn("forged", reason)


if __name__ == "__main__":
    unittest.main()
