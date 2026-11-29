"""HTTPS gate server: real TLS on 127.0.0.1 with a self-signed certificate created for the test."""
import datetime
import http.client
import json
import ssl
import threading
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from jobmgr import gate_auth
from jobmgr.gate_auth import NonceStore, sign
from jobmgr.gate_server import MAX_BODY, GateServer, main, make_tls_context
from jobmgr.usage_ledger import UsageLedger
from helpers import temp_dir

KEY = bytes(range(32))
BODY = json.dumps({"ctx": {"run_id": "RUN-2026-11-30-0800", "task_id": "scan", "action_id": "a-1",
                           "action_type": "send_invitation", "target_key": "linkedin:abc"},
                   "facts": {}}).encode("utf-8")


def make_cert(directory: Path):
    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1"))]),
                           critical=False)
            .sign(k, hashes.SHA256()))
    cert_path, key_path = directory / "cert.pem", directory / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    return cert_path, key_path


class GateServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = temp_dir()
        d = Path(cls.tmp.name)
        cls.cert, cls.key = make_cert(d)
        ctx = make_tls_context(cls.cert, cls.key)
        cls.server = GateServer(("127.0.0.1", 0), {"linkedin-agent": KEY}, NonceStore(str(d / "n.sqlite")),
                                UsageLedger(str(d / "u.sqlite")), ctx)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.server.nonces.close()
        cls.server.ledger.close()
        cls.tmp.cleanup()

    def client(self, verify=True):
        ctx = ssl.create_default_context(cafile=str(self.cert)) if verify else ssl.create_default_context()
        return http.client.HTTPSConnection("127.0.0.1", self.port, context=ctx, timeout=5)

    def signed(self, body=BODY, nonce="nonce-0123456789ab", ts=None, agent="linkedin-agent", key=KEY):
        import time
        ts = int(time.time()) if ts is None else ts
        sig = sign(key, "POST", "/decide", str(ts), nonce, body)
        return {"Content-Type": "application/json", gate_auth.HEADER_AGENT: agent,
                gate_auth.HEADER_TIMESTAMP: str(ts), gate_auth.HEADER_NONCE: nonce,
                gate_auth.HEADER_SIGNATURE: sig}

    def post(self, headers, body=BODY, path="/decide"):
        conn = self.client()
        try:
            conn.request("POST", path, body=body, headers=headers)
            resp = conn.getresponse()
            return resp.status, json.loads(resp.read().decode("utf-8") or "{}")
        finally:
            conn.close()

    def test_signed_request_gets_a_decision(self):
        status, obj = self.post(self.signed())
        self.assertEqual(status, 200)
        self.assertIn("allowed", obj)
        self.assertFalse(obj["allowed"])  # shipped policy denies side effects

    def test_unsigned_request_is_401_and_denied(self):
        status, obj = self.post({"Content-Type": "application/json"})
        self.assertEqual((status, obj["allowed"]), (401, False))

    def test_replayed_signed_request_is_refused_the_second_time(self):
        h = self.signed(nonce="nonce-replay-0001abc")
        self.assertEqual(self.post(h)[0], 200)
        status, obj = self.post(h)
        self.assertEqual(status, 401)
        self.assertIn("nonce", obj["reason"])

    def test_other_methods_are_405(self):
        for method in ("GET", "PUT", "DELETE"):
            with self.subTest(method=method):
                conn = self.client()
                try:
                    conn.request(method, "/decide")
                    self.assertEqual(conn.getresponse().status, 405)
                finally:
                    conn.close()

    def test_unknown_path_is_404(self):
        status, obj = self.post(self.signed(), path="/other")
        self.assertEqual(status, 404)
        self.assertFalse(obj["allowed"])

    def test_missing_content_length_is_411(self):
        conn = self.client()
        try:
            conn.putrequest("POST", "/decide", skip_accept_encoding=True)
            conn.putheader("Content-Type", "application/json")
            conn.endheaders()
            self.assertEqual(conn.getresponse().status, 411)
        finally:
            conn.close()

    def test_oversized_body_is_413_without_reading_it(self):
        conn = self.client()
        try:
            conn.putrequest("POST", "/decide", skip_accept_encoding=True)
            conn.putheader("Content-Length", str(MAX_BODY + 1))
            conn.endheaders()
            self.assertEqual(conn.getresponse().status, 413)
        finally:
            conn.close()

    def test_client_without_the_server_certificate_is_refused(self):
        conn = self.client(verify=False)
        with self.assertRaises(ssl.SSLError):
            conn.request("POST", "/decide", body=BODY, headers=self.signed(nonce="nonce-untrusted-0002"))
        conn.close()


class StartupTests(unittest.TestCase):
    def test_refuses_to_start_without_a_key_file(self):
        tmp = temp_dir()
        try:
            cert, key = make_cert(Path(tmp.name))
            code = main(["--cert", str(cert), "--key", str(key),
                         "--agent-keys", str(Path(tmp.name) / "absent.json"),
                         "--nonces", str(Path(tmp.name) / "n.sqlite"), "--usage", str(Path(tmp.name) / "u.sqlite"),
                         "--port", "0"])
            self.assertEqual(code, 2)
        finally:
            tmp.cleanup()

    def test_default_bind_address_is_localhost(self):
        import inspect
        src = inspect.getsource(main)
        self.assertIn('"--host", default="127.0.0.1"', src)


if __name__ == "__main__":
    unittest.main()
