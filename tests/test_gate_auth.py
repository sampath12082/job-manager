"""Authenticated decision endpoint: signature, freshness, replay, key file, and fail-closed handling."""
import copy
import inspect
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from jobmgr import gate_auth, policy_gate
from jobmgr.gate_auth import (AuthError, KeysUnavailable, NonceStore, authenticate, handle_decide,
                              load_agent_keys, sign)
from helpers import temp_dir

NOW = 1_800_000_000
KEY = bytes(range(32))
KEYS = {"linkedin-agent": KEY}
BODY = json.dumps({"ctx": {"run_id": "RUN-2026-11-30-0800", "task_id": "scan", "action_id": "a-1",
                           "action_type": "send_invitation", "target_key": "linkedin:abc"},
                   "usage": {"invitations": 0, "pending_invitations": 0, "messages": 0, "applications": 0},
                   "facts": {}}).encode("utf-8")


def signed_headers(body=BODY, agent="linkedin-agent", ts=NOW, nonce="nonce-0123456789ab", key=KEY,
                   method="POST", path="/decide"):
    sig = sign(key, method, path, str(ts), nonce, body)
    return {gate_auth.HEADER_AGENT: agent, gate_auth.HEADER_TIMESTAMP: str(ts),
            gate_auth.HEADER_NONCE: nonce, gate_auth.HEADER_SIGNATURE: sig}


class _NonceFixture:
    def setUp(self):
        self.tmp = temp_dir()
        self.nonces = NonceStore(str(Path(self.tmp.name) / "nonces.sqlite"))

    def tearDown(self):
        self.nonces.close()
        self.tmp.cleanup()

    def auth(self, headers, body=BODY, now=NOW):
        return authenticate("POST", "/decide", headers, body, KEYS, self.nonces, now)

class GateAuthTests(_NonceFixture, unittest.TestCase):
    def test_valid_request_is_accepted(self):
        self.assertEqual(self.auth(signed_headers()), "linkedin-agent")

    def test_wrong_key_is_rejected(self):
        with self.assertRaises(AuthError):
            self.auth(signed_headers(key=bytes(32)))

    def test_tampered_body_is_rejected(self):
        with self.assertRaises(AuthError):
            self.auth(signed_headers(), body=BODY.replace(b"linkedin:abc", b"linkedin:xyz"))

    def test_signature_bound_to_method_and_path(self):
        h = signed_headers(method="GET")
        with self.assertRaises(AuthError):
            self.auth(h)

    def test_unknown_agent_is_rejected(self):
        with self.assertRaisesRegex(AuthError, "unknown agent"):
            self.auth(signed_headers(agent="someone-else"))

    def test_missing_header_is_rejected(self):
        h = signed_headers()
        del h[gate_auth.HEADER_SIGNATURE]
        with self.assertRaisesRegex(AuthError, "missing"):
            self.auth(h)

    def test_stale_timestamp_is_rejected(self):
        with self.assertRaisesRegex(AuthError, "freshness"):
            self.auth(signed_headers(ts=NOW - 301))

    def test_future_timestamp_is_rejected(self):
        with self.assertRaisesRegex(AuthError, "freshness"):
            self.auth(signed_headers(ts=NOW + 61))

    def test_replayed_nonce_is_rejected(self):
        h = signed_headers()
        self.auth(h)
        with self.assertRaisesRegex(AuthError, "nonce already used"):
            self.auth(h)

    def test_failed_signature_does_not_consume_the_nonce(self):
        nonce = "nonce-0123456789ab"
        with self.assertRaises(AuthError):
            self.auth(signed_headers(key=bytes(32), nonce=nonce))
        self.assertEqual(self.auth(signed_headers(nonce=nonce)), "linkedin-agent")

    def test_malformed_nonce_is_rejected(self):
        with self.assertRaisesRegex(AuthError, "bad nonce"):
            self.auth(signed_headers(nonce="short"))

    def test_nonce_store_survives_reopen(self):
        path = str(Path(self.tmp.name) / "persist.sqlite")
        first = NonceStore(path)
        self.assertTrue(first.consume("a", "n" * 20, NOW, NOW))
        first.close()
        second = NonceStore(path)
        self.assertFalse(second.consume("a", "n" * 20, NOW, NOW))
        second.close()


class HandleDecideTests(_NonceFixture, unittest.TestCase):
    def test_allowed_path_depends_on_the_gate_not_the_caller(self):
        status, body = handle_decide("POST", "/decide", signed_headers(), BODY, KEYS, self.nonces, NOW)
        self.assertEqual(status, 200)
        self.assertFalse(body["allowed"])  # shipped policy denies side effects
        self.assertIn("reason", body)

    def test_unauthenticated_request_is_401_and_denied(self):
        status, body = handle_decide("POST", "/decide", signed_headers(key=bytes(32)), BODY, KEYS, self.nonces, NOW)
        self.assertEqual((status, body["allowed"]), (401, False))

    def test_bad_json_is_400_after_authentication(self):
        bad = b"{not json"
        status, body = handle_decide("POST", "/decide", signed_headers(body=bad), bad, KEYS, self.nonces, NOW)
        self.assertEqual((status, body["allowed"]), (400, False))

    def test_missing_ctx_is_400(self):
        raw = json.dumps({"usage": {}}).encode()
        status, _ = handle_decide("POST", "/decide", signed_headers(body=raw), raw, KEYS, self.nonces, NOW)
        self.assertEqual(status, 400)

    def test_bad_action_context_is_400(self):
        payload = json.loads(BODY)
        payload["ctx"]["run_id"] = "x"  # too short to be a valid identifier
        raw = json.dumps(payload).encode()
        status, _ = handle_decide("POST", "/decide", signed_headers(body=raw), raw, KEYS, self.nonces, NOW)
        self.assertEqual(status, 400)

    def test_gate_exception_fails_closed(self):
        with mock.patch.object(policy_gate, "decide", side_effect=RuntimeError("boom")):
            status, body = handle_decide("POST", "/decide", signed_headers(), BODY, KEYS, self.nonces, NOW)
        self.assertEqual((status, body["allowed"]), (500, False))
        self.assertIn("fail closed", body["reason"])

    def test_caller_cannot_choose_the_policy_or_keys(self):
        payload = json.loads(BODY)
        payload["policy"] = {"outreach": {"auto_send_invitations": True}}
        payload["keys"] = {"linkedin-agent": "00" * 32}
        raw = json.dumps(payload).encode()
        with mock.patch.object(policy_gate, "decide", wraps=policy_gate.decide) as spy:
            status, body = handle_decide("POST", "/decide", signed_headers(body=raw), raw, KEYS, self.nonces, NOW)
        self.assertFalse(body["allowed"])
        self.assertEqual(spy.call_count, 1)
        args, kwargs = spy.call_args
        self.assertEqual(len(args), 3)
        self.assertEqual(kwargs, {})
        self.assertNotIn("policy", args[2] if len(args) > 2 else {})

    def test_public_api_has_no_key_or_policy_parameter(self):
        self.assertEqual(list(inspect.signature(handle_decide).parameters),
                         ["method", "path", "headers", "body", "keys", "nonces", "now"])
        # the keys argument is supplied by the server from the root-owned file, never from the request body


class KeyFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = temp_dir()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _write(self, obj, mode=0o600):
        path = self.dir / "agent_keys.json"
        path.write_text(json.dumps(obj), encoding="utf-8")
        os.chmod(path, mode)
        return path

    def test_missing_file_fails_closed(self):
        with self.assertRaises(KeysUnavailable):
            load_agent_keys(self.dir / "absent.json")

    def test_malformed_json_fails_closed(self):
        path = self.dir / "agent_keys.json"
        path.write_text("{bad", encoding="utf-8")
        os.chmod(path, 0o600)
        with self.assertRaises(KeysUnavailable):
            load_agent_keys(path)

    def test_malformed_entry_fails_closed(self):
        with self.assertRaises(KeysUnavailable):
            load_agent_keys(self._write({"ok-agent": "zz"}))

    def test_empty_object_fails_closed(self):
        with self.assertRaises(KeysUnavailable):
            load_agent_keys(self._write({}))

    def test_writable_key_file_fails_closed(self):
        with self.assertRaises(KeysUnavailable):
            load_agent_keys(self._write({"linkedin-agent": KEY.hex()}, mode=0o666))

    def test_symlinked_key_file_fails_closed(self):
        real = self._write({"linkedin-agent": KEY.hex()})
        link = self.dir / "link.json"
        os.symlink(real, link)
        with self.assertRaises(KeysUnavailable):
            load_agent_keys(link)

    def test_default_key_path_is_fixed(self):
        self.assertEqual(gate_auth.AGENT_KEYS_PATH, Path("/etc/jobmgr/agent_keys.json"))

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "positive control needs root ownership")
    def test_root_owned_read_only_keys_load(self):
        self.assertEqual(load_agent_keys(self._write({"linkedin-agent": KEY.hex()})), {"linkedin-agent": KEY})


if __name__ == "__main__":
    unittest.main()
