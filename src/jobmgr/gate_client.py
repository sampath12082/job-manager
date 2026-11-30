"""Agent-side signer for the gate's decision endpoint.

Reads this agent's own key from a private, owner-only file and produces the four X-Jobmgr-* headers that
gate_auth.authenticate() expects. The gate never sees the key file; only the signature travels.

The key file is a JSON object of the form {"<agent>": "<64+ hex chars>"}. It must be readable only by its
owner (mode 0600 or stricter) and must not be a symlink. Any problem raises ClientKeyError: fail closed.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import stat
import time
from pathlib import Path
from typing import Optional

from .gate_auth import (HEADER_AGENT, HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIMESTAMP, sign)

DEFAULT_KEY_PATH = Path("/home/claude/.jobmgr/agent_keys.json")
DEFAULT_AGENT = "jobmgr-agent"
_AGENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_\-]{2,63}$")


class ClientKeyError(RuntimeError):
    """The agent key file is missing, unsafe, or does not contain the requested agent."""


def load_client_key(agent: str = DEFAULT_AGENT, path: Path = DEFAULT_KEY_PATH) -> bytes:
    """Return this agent's key bytes. Refuses files that are symlinks or readable by group or others."""
    if not _AGENT.match(agent):
        raise ClientKeyError("agent id is malformed")
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ClientKeyError(f"agent key file not found at {path}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ClientKeyError("agent key path must be a regular file, not a link")
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise ClientKeyError("agent key file must be mode 0600 or stricter")
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ClientKeyError("agent key file is not valid JSON") from exc
    hexkey = raw.get(agent) if isinstance(raw, dict) else None
    if not isinstance(hexkey, str) or not re.fullmatch(r"[0-9a-f]{64,}", hexkey):
        raise ClientKeyError(f"no valid key for agent {agent!r} in key file")
    return bytes.fromhex(hexkey)


def signed_headers(method: str, path: str, body: bytes = b"", agent: str = DEFAULT_AGENT,
                   key_path: Path = DEFAULT_KEY_PATH, now: Optional[int] = None,
                   nonce: Optional[str] = None) -> dict[str, str]:
    """Return the X-Jobmgr-* headers for one request. Each call uses a fresh nonce."""
    key = load_client_key(agent, key_path)
    timestamp = str(int(time.time()) if now is None else now)
    nonce = nonce or secrets.token_urlsafe(24)  # 32 url-safe characters, within the gate's 16-64 rule
    signature = sign(key, method, path, timestamp, nonce, body)
    return {
        HEADER_AGENT: agent,
        HEADER_TIMESTAMP: timestamp,
        HEADER_NONCE: nonce,
        HEADER_SIGNATURE: signature,
    }
