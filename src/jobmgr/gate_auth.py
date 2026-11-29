"""Authenticated decision endpoint logic for the gate.

Each agent holds its own HMAC-SHA256 key. The gate does not send or store the agent's secret on the agent side.

Request headers:
  X-Jobmgr-Agent       agent id (must match a key in the root-owned key file)
  X-Jobmgr-Timestamp   unix seconds; must be within the freshness window
  X-Jobmgr-Nonce       16-64 chars [A-Za-z0-9_-]; accepted once per agent within the window
  X-Jobmgr-Signature   hex HMAC-SHA256 over the canonical string below

Canonical string (joined with newlines):
  METHOD, PATH, TIMESTAMP, NONCE, hex SHA-256 of the raw body

Order of checks: agent known, timestamp fresh, signature valid, then the nonce is consumed. A request that
fails the signature check does not use up a nonce.

The caller's `usage` field is ignored. Usage counts come from the gate's own UsageLedger, read and updated
in the same transaction as the decision. `facts` are supplied by the caller and are checked by the gate.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Mapping, Optional

from . import policy_gate
from .contracts import ActionContext
from .policy_source import _location_problem
from .usage_ledger import UsageLedger

AGENT_KEYS_PATH = Path("/etc/jobmgr/agent_keys.json")
FRESHNESS_SECONDS = 300
FUTURE_SKEW_SECONDS = 60
_AGENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_\-]{2,63}$")
_NONCE = re.compile(r"^[A-Za-z0-9_\-]{16,64}$")

HEADER_AGENT = "X-Jobmgr-Agent"
HEADER_TIMESTAMP = "X-Jobmgr-Timestamp"
HEADER_NONCE = "X-Jobmgr-Nonce"
HEADER_SIGNATURE = "X-Jobmgr-Signature"


class AuthError(Exception):
    """The request is not authenticated. Maps to HTTP 401 at the server layer."""


class KeysUnavailable(RuntimeError):
    """The agent key file is missing, unsafe, or malformed. The gate refuses every request."""


def load_agent_keys(path: Path = AGENT_KEYS_PATH) -> dict[str, bytes]:
    """Load agent keys from a root-owned, non-writable file. Fails closed on any problem."""
    import os
    try:
        file_st = os.lstat(path)
        dir_st = os.lstat(Path(path).parent)
    except OSError as exc:
        raise KeysUnavailable(f"agent key file not readable at {path}") from exc
    for st, label in ((file_st, "agent key file"), (dir_st, "agent key directory")):
        problem = _location_problem(st, label)
        if problem:
            raise KeysUnavailable(f"agent key location check failed: {problem}")
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise KeysUnavailable("agent key file is not valid JSON") from exc
    if not isinstance(raw, dict) or not raw:
        raise KeysUnavailable("agent key file must be a non-empty object")
    keys: dict[str, bytes] = {}
    for agent, hexkey in raw.items():
        if not _AGENT.match(agent) or not isinstance(hexkey, str) or not re.fullmatch(r"[0-9a-f]{64,}", hexkey):
            raise KeysUnavailable(f"agent key entry is malformed: {agent!r}")
        keys[agent] = bytes.fromhex(hexkey)
    return keys


class NonceStore:
    """Single-use nonces per agent, kept in SQLite so a restart does not reopen the window."""

    def __init__(self, path: str):
        self._lock = threading.RLock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.execute("CREATE TABLE IF NOT EXISTS nonces (agent TEXT NOT NULL, nonce TEXT NOT NULL, "
                         "ts INTEGER NOT NULL, PRIMARY KEY (agent, nonce))")
        self._db.commit()

    def consume(self, agent: str, nonce: str, ts: int, now: int) -> bool:
        """True when the nonce is new. Old entries outside the window are pruned first."""
        with self._lock, self._db:
            self._db.execute("DELETE FROM nonces WHERE ts < ?", (now - FRESHNESS_SECONDS,))
            try:
                self._db.execute("INSERT INTO nonces (agent, nonce, ts) VALUES (?, ?, ?)", (agent, nonce, ts))
            except sqlite3.IntegrityError:
                return False
        return True

    def close(self) -> None:
        self._db.close()


def canonical_string(method: str, path: str, timestamp: str, nonce: str, body: bytes) -> bytes:
    body_hash = hashlib.sha256(body).hexdigest()
    return "\n".join([method.upper(), path, timestamp, nonce, body_hash]).encode("utf-8")


def sign(key: bytes, method: str, path: str, timestamp: str, nonce: str, body: bytes) -> str:
    """Used by the agent side and by tests. The gate never signs."""
    return hmac.new(key, canonical_string(method, path, timestamp, nonce, body), hashlib.sha256).hexdigest()


def authenticate(method: str, path: str, headers: Mapping[str, str], body: bytes,
                 keys: Mapping[str, bytes], nonces: NonceStore, now: Optional[int] = None) -> str:
    """Return the agent id if the request is authentic and fresh. Raises AuthError otherwise."""
    now = int(time.time()) if now is None else now
    agent = headers.get(HEADER_AGENT, "")
    timestamp = headers.get(HEADER_TIMESTAMP, "")
    nonce = headers.get(HEADER_NONCE, "")
    signature = headers.get(HEADER_SIGNATURE, "")
    if not agent or not timestamp or not nonce or not signature:
        raise AuthError("missing authentication header")
    key = keys.get(agent)
    if key is None:
        raise AuthError("unknown agent")
    if not re.fullmatch(r"-?\d{1,12}", timestamp):
        raise AuthError("bad timestamp")
    ts = int(timestamp)
    if ts < now - FRESHNESS_SECONDS or ts > now + FUTURE_SKEW_SECONDS:
        raise AuthError("timestamp outside the freshness window")
    if not _NONCE.match(nonce):
        raise AuthError("bad nonce")
    expected = sign(key, method, path, timestamp, nonce, body)
    if not hmac.compare_digest(expected, signature.lower()):
        raise AuthError("bad signature")
    if not nonces.consume(agent, nonce, ts, now):
        raise AuthError("nonce already used")
    return agent


_CTX_FIELDS = ("run_id", "task_id", "action_id", "action_type", "target_key")


def handle_decide(method: str, path: str, headers: Mapping[str, str], body: bytes,
                  keys: Mapping[str, bytes], nonces: NonceStore, ledger: UsageLedger,
                  now: Optional[int] = None) -> tuple[int, dict[str, Any]]:
    """Authenticate, then ask the gate. Returns (HTTP status, JSON-able body). Every failure denies."""
    try:
        agent = authenticate(method, path, headers, body, keys, nonces, now)
    except AuthError as exc:
        return 401, {"allowed": False, "reason": f"unauthenticated: {exc}"}
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return 400, {"allowed": False, "reason": "body is not valid JSON"}
    if not isinstance(payload, dict) or not isinstance(payload.get("ctx"), dict):
        return 400, {"allowed": False, "reason": "body needs a ctx object"}
    facts = payload.get("facts", {})
    if not isinstance(facts, dict):
        return 400, {"allowed": False, "reason": "facts must be an object"}
    try:
        ctx = ActionContext(**{k: payload["ctx"][k] for k in _CTX_FIELDS})
    except (KeyError, TypeError, ValueError) as exc:
        return 400, {"allowed": False, "reason": f"bad action context: {exc}"}
    now_s = int(time.time()) if now is None else now
    try:
        # payload["usage"], if present, is ignored: counts come from the gate's own ledger only
        decision = ledger.decide_and_reserve(ctx, now_s, lambda usage: policy_gate.decide(ctx, usage, facts))
    except Exception as exc:  # any internal failure is a denial, never an allow
        return 500, {"allowed": False, "reason": f"gate error ({type(exc).__name__}), fail closed"}
    return 200, {"allowed": bool(decision.allowed), "reason": decision.reason, "agent": agent}
