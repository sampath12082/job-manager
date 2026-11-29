"""Signed attestations for ledger health and schema captures.

An attestation is a JSON payload signed with Ed25519. The verifier checks:
  - the signature (authentic: made by the holder of the private key)
  - run_id and policy_version match the run being gated (bound: not reusable across runs or policies)
  - issued_at is recent and not in the future (fresh)

Limit: the signature only proves who held the key. The signing key must live in a process
the scheduled agent cannot read (for example a small signing service). If the agent holds
the key, the attestation is not authentic in any meaningful sense. This module does not
decide where the key lives; that is a deployment blocker recorded in the review report.
"""
import base64
import json
from datetime import datetime, timedelta
from typing import Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

MAX_AGE = timedelta(minutes=30)
FUTURE_SKEW = timedelta(minutes=2)
_TS_FORMAT = "%Y-%m-%d %H:%M"


def _parse(text) -> datetime:
    """Accept "YYYY-MM-DD HH:MM" or "YYYY-MM-DDTHH:MM[:SS]"; anything else raises ValueError."""
    if not isinstance(text, str):
        raise ValueError("not a timestamp")
    return datetime.strptime(text.replace("T", " ")[:16], _TS_FORMAT)


def _canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign(private_key: Ed25519PrivateKey, component: str, run_id: str, policy_version: str,
         issued_at: str, body: dict) -> dict:
    payload = {"component": component, "run_id": run_id, "policy_version": policy_version,
               "issued_at": issued_at, "body": body}
    sig = private_key.sign(_canonical(payload))
    return {"payload": payload, "signature": base64.b64encode(sig).decode("ascii")}


def verify(public_key: Ed25519PublicKey, attestation, component: str, run_id: str,
           policy_version: str, now_iso: str) -> Tuple[bool, str, Optional[dict]]:
    """Return (ok, reason, body). Any malformed input is refused, never accepted."""
    if not isinstance(attestation, dict) or "payload" not in attestation or "signature" not in attestation:
        return False, "attestation missing or malformed", None
    payload = attestation["payload"]
    if not isinstance(payload, dict):
        return False, "attestation payload malformed", None
    try:
        sig = base64.b64decode(attestation["signature"], validate=True)
        public_key.verify(sig, _canonical(payload))
    except (InvalidSignature, ValueError, TypeError):
        return False, "attestation signature invalid (forged or altered)", None
    if payload.get("component") != component:
        return False, f"attestation is for '{payload.get('component')}', expected '{component}'", None
    if payload.get("run_id") != run_id:
        return False, "attestation is bound to a different run_id", None
    if payload.get("policy_version") != policy_version:
        return False, "attestation is bound to a different policy_version", None
    try:
        issued = _parse(payload["issued_at"])
        now = _parse(now_iso)
    except (KeyError, TypeError, ValueError):
        return False, "attestation or current time has no valid timestamp (fail closed)", None
    if now - issued > MAX_AGE:
        return False, f"attestation issued {payload['issued_at']} is stale (max {MAX_AGE})", None
    if issued > now + FUTURE_SKEW:
        return False, "attestation issued in the future", None
    body = payload.get("body")
    if not isinstance(body, dict):
        return False, "attestation body missing", None
    return True, "ok", body
