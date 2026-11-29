"""HTTPS front end for the gate's decision endpoint. Authentication and decisions live in gate_auth.

Binds to 127.0.0.1 by default. Serves one route: POST /decide. Requests are handled one at a time, so the
SQLite connections are never shared across threads. Every failure returns a denial in JSON.

Start: python3 -m jobmgr.gate_server --cert CERT --key KEY [--host 127.0.0.1] [--port 8443]
The server refuses to start if the agent key file is missing or unsafe.
"""
from __future__ import annotations

import argparse
import json
import ssl
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from .gate_auth import AGENT_KEYS_PATH, KeysUnavailable, NonceStore, handle_decide, load_agent_keys
from .usage_ledger import UsageLedger

MAX_BODY = 65536
ROUTE = "/decide"


class GateHandler(BaseHTTPRequestHandler):
    server_version = "jobmgr-gate"
    sys_version = ""

    def log_message(self, fmt, *args):  # no request bodies or secrets in logs
        sys.stderr.write("gate %s %s\n" % (self.command, self.path.split("?")[0]))

    def _send(self, status: int, obj: dict) -> None:
        data = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(405, {"allowed": False, "reason": "method not allowed"})

    def do_PUT(self):
        self._send(405, {"allowed": False, "reason": "method not allowed"})

    def do_DELETE(self):
        self._send(405, {"allowed": False, "reason": "method not allowed"})

    def do_POST(self):
        if self.path.split("?")[0] != ROUTE:
            self._send(404, {"allowed": False, "reason": "not found"})
            return
        length_header = self.headers.get("Content-Length")
        if length_header is None or not length_header.isdigit():
            self._send(411, {"allowed": False, "reason": "content length required"})
            return
        length = int(length_header)
        if length > MAX_BODY:
            self._send(413, {"allowed": False, "reason": "body too large"})
            return
        body = self.rfile.read(length)
        status, obj = handle_decide("POST", ROUTE, self.headers, body,
                                    self.server.keys, self.server.nonces, self.server.ledger)
        self._send(status, obj)


class GateServer(HTTPServer):
    def __init__(self, address, keys, nonces, ledger, tls_context=None):
        self.keys, self.nonces, self.ledger = keys, nonces, ledger
        self._tls = tls_context
        super().__init__(address, GateHandler)

    def get_request(self):
        # Wrap each accepted connection; the TLS handshake then runs per request, not inside accept().
        sock, addr = self.socket.accept()
        if self._tls is not None:
            sock = self._tls.wrap_socket(sock, server_side=True)
        return sock, addr


def make_tls_context(cert: Path, key: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
    return ctx


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="jobmgr gate decision endpoint")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--cert", type=Path, required=True)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--agent-keys", type=Path, default=AGENT_KEYS_PATH)
    parser.add_argument("--nonces", default="/var/lib/jobmgr/nonces.sqlite")
    parser.add_argument("--usage", default="/var/lib/jobmgr/usage.sqlite")
    args = parser.parse_args(argv)
    try:
        keys = load_agent_keys(args.agent_keys)
    except KeysUnavailable as exc:
        sys.stderr.write(f"refusing to start: {exc}\n")
        return 2
    server = GateServer((args.host, args.port), keys, NonceStore(args.nonces), UsageLedger(args.usage),
                        make_tls_context(args.cert, args.key))
    sys.stderr.write(f"gate listening on https://{args.host}:{args.port}{ROUTE}\n")
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
