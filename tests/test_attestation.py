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


import hashlib
import os
import stat
import tempfile
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from jobmgr.attestation import TrustConfig, TrustedKeyUnavailable, _lstat_problem, check_trust_root, load_trusted_public_key


def _pem(pub):
    return pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def _pin(pub):
    return hashlib.sha256(pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).hexdigest()


class TrustedKeyLoadingTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = Path(self.dir.name) / "key.pem"

    def tearDown(self):
        self.dir.cleanup()

    def trust(self, pin=None, require_root_owned=False):
        return TrustConfig(self.path, _pin(KEY.public_key()) if pin is None else pin, require_root_owned)

    def test_loads_pinned_ed25519_key(self):
        self.path.write_bytes(_pem(KEY.public_key()))
        loaded = load_trusted_public_key(self.trust())
        self.assertEqual(_pin(loaded), _pin(KEY.public_key()))

    def test_missing_key_file_is_unavailable(self):
        with self.assertRaises(TrustedKeyUnavailable):
            load_trusted_public_key(self.trust())

    def test_garbage_file_is_unavailable(self):
        self.path.write_bytes(b"not a key")
        with self.assertRaises(TrustedKeyUnavailable):
            load_trusted_public_key(self.trust())

    def test_non_ed25519_key_is_refused(self):
        rsa_pub = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
        self.path.write_bytes(_pem(rsa_pub))
        with self.assertRaises(TrustedKeyUnavailable):
            load_trusted_public_key(self.trust(pin="00" * 32))

    def test_key_not_matching_pin_is_refused(self):
        self.path.write_bytes(_pem(KEY.public_key()))
        with self.assertRaises(TrustedKeyUnavailable) as ctx:
            load_trusted_public_key(self.trust(pin="ab" * 32))
        self.assertIn("pinned fingerprint", str(ctx.exception))

    def test_no_pin_configured_is_refused(self):
        self.path.write_bytes(_pem(KEY.public_key()))
        with self.assertRaises(TrustedKeyUnavailable) as ctx:
            load_trusted_public_key(TrustConfig(self.path, None, False))
        self.assertIn("no pinned", str(ctx.exception))

    def test_key_replaced_by_other_key_is_refused(self):
        self.path.write_bytes(_pem(KEY.public_key()))
        pinned = self.trust()
        load_trusted_public_key(pinned)  # first load succeeds
        self.path.write_bytes(_pem(OTHER.public_key()))  # tamper: replace the key file
        with self.assertRaises(TrustedKeyUnavailable):
            load_trusted_public_key(pinned)

    def test_default_checks_refuse_file_not_owned_by_root(self):
        self.path.write_bytes(_pem(KEY.public_key()))
        if os.name == "posix" and os.getuid() == 0:
            os.chown(self.path, 65534, 65534)  # hand the file to nobody so the root check must refuse it
        with self.assertRaises(TrustedKeyUnavailable) as ctx:
            check_trust_root(self.path, require_root_owned=True)
        self.assertIn("not owned by root", str(ctx.exception))

    def test_symlink_is_refused(self):
        real = Path(self.dir.name) / "real.pem"
        real.write_bytes(_pem(KEY.public_key()))
        link = Path(self.dir.name) / "link.pem"
        os.symlink(real, link)
        with self.assertRaises(TrustedKeyUnavailable) as ctx:
            check_trust_root(link, require_root_owned=False)
        self.assertIn("symbolic link", str(ctx.exception))

    def test_permission_rules_on_stat_results(self):
        root_ok = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0)
        self.assertIsNone(_lstat_problem(root_ok, "key file", True))
        self.assertIn("not owned by root", _lstat_problem(SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=1000),
                                                          "key file", True))
        self.assertIn("writable by group or others",
                      _lstat_problem(SimpleNamespace(st_mode=stat.S_IFREG | 0o664, st_uid=0), "key file", True))
        self.assertIn("writable by group or others",
                      _lstat_problem(SimpleNamespace(st_mode=stat.S_IFREG | 0o646, st_uid=0), "key file", True))
        self.assertIsNone(_lstat_problem(SimpleNamespace(st_mode=stat.S_IFREG | 0o664, st_uid=1000),
                                         "key file", False))

    def test_default_path_is_protected_location_outside_repo(self):
        self.assertEqual(str(att.SHIPPED_TRUSTED_KEY_PATH), "/etc/jobmgr/attestation_public_key.pem")


if __name__ == "__main__":
    unittest.main()
