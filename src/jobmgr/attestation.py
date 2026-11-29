"""Signed attestations for ledger health and schema captures.

An attestation is a JSON payload signed with Ed25519. The verifier checks:
  - the signature (made by the holder of the private key)
  - run_id, policy_version and component match the run being gated
  - issued_at is recent and not in the future

Trust root. The verifying key is NOT taken from the caller. It is read from a TrustConfig:
  - a fixed path (SHIPPED_TRUSTED_KEY_PATH, /etc/jobmgr/attestation_public_key.pem),
  - a pinned SHA-256 of the raw public key (policy attestation.trusted_key_sha256),
  - an ownership and permission check: the key file and its parent directory must be root-owned,
    not symlinks, and not writable by group or others (require_root_owned=True).
A key that does not match the pin, or any failed check, raises TrustedKeyUnavailable and the gate
fails closed.

The gate builds its TrustConfig itself from the module constant and the policy pin. Callers cannot
supply a path, pin or ownership setting to the production gate (policy_gate.decide has no such
parameter). Only the test module passes its own TrustConfig, through a private function.

Limits (not enforced in this repo):
  - The check runs at load time. A file replaced after the check is not detected (TOCTOU).
  - Ownership checks prove nothing if agents run as root or can write the directory.
  - The private key must live in a signing service the agents cannot read. No such service exists.
  - Python cannot stop code that imports private functions or edits this module. Protecting the
    module and the key file is a deployment control, not something this repo enforces.
"""
import base64
import hashlib
import json
import os
import stat
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

MAX_AGE = timedelta(minutes=30)
FUTURE_SKEW = timedelta(minutes=2)
_TS_FORMAT = "%Y-%m-%d %H:%M"

SHIPPED_TRUSTED_KEY_PATH = Path("/etc/jobmgr/attestation_public_key.pem")


class TrustedKeyUnavailable(RuntimeError):
    """The trusted verifying key cannot be loaded or does not match its pin. The gate must refuse."""


@dataclass(frozen=True)
class TrustConfig:
    path: Path
    expected_sha256: Optional[str]
    require_root_owned: bool = True


def shipped_trust(policy: dict) -> TrustConfig:
    pin = (policy.get("attestation") or {}).get("trusted_key_sha256")
    return TrustConfig(SHIPPED_TRUSTED_KEY_PATH, pin, True)


def _lstat_problem(st, label: str, require_root_owned: bool) -> Optional[str]:
    """Return why an lstat result is not acceptable as a trust root component, or None."""
    if stat.S_ISLNK(st.st_mode):
        return f"{label} is a symbolic link"
    if not require_root_owned:
        return None
    if os.name != "posix":
        return f"{label}: ownership cannot be verified on this platform"
    if st.st_uid != 0:
        return f"{label} is not owned by root (uid {st.st_uid})"
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return f"{label} is writable by group or others"
    return None


def check_trust_root(path: Path, require_root_owned: bool = True) -> None:
    try:
        file_st = os.lstat(path)
        dir_st = os.lstat(Path(path).parent)
    except OSError as exc:
        raise TrustedKeyUnavailable(f"trusted attestation key not readable at {path}") from exc
    if stat.S_ISLNK(file_st.st_mode):
        raise TrustedKeyUnavailable("trust root check failed: key file is a symbolic link")
    if not stat.S_ISREG(file_st.st_mode):
        raise TrustedKeyUnavailable("trusted attestation key is not a regular file")
    for problem in (_lstat_problem(file_st, "key file", require_root_owned),
                    _lstat_problem(dir_st, "key directory", require_root_owned)):
        if problem:
            raise TrustedKeyUnavailable(f"trust root check failed: {problem}")


def load_trusted_public_key(trust: TrustConfig) -> Ed25519PublicKey:
    if trust.expected_sha256 is None:
        raise TrustedKeyUnavailable("no pinned key fingerprint configured (attestation.trusted_key_sha256)")
    check_trust_root(trust.path, trust.require_root_owned)
    try:
        data = Path(trust.path).read_bytes()
    except OSError as exc:
        raise TrustedKeyUnavailable(f"trusted attestation key not readable at {trust.path}") from exc
    try:
        key = serialization.load_pem_public_key(data)
    except (ValueError, TypeError) as exc:
        raise TrustedKeyUnavailable("trusted attestation key is not a valid PEM public key") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise TrustedKeyUnavailable("trusted attestation key is not Ed25519")
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if hashlib.sha256(raw).hexdigest() != trust.expected_sha256:
        raise TrustedKeyUnavailable("trusted attestation key does not match the pinned fingerprint")
    return key


def _canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _parse(text) -> datetime:
    """Accept "YYYY-MM-DD HH:MM" or "YYYY-MM-DDTHH:MM[:SS]"; anything else raises ValueError."""
    if not isinstance(text, str):
        raise ValueError("not a timestamp")
    return datetime.strptime(text.replace("T", " ")[:16], _TS_FORMAT)


def sign(private_key: Ed25519PrivateKey, component: str, run_id: str, policy_version: str,
         issued_at: str, body: dict) -> dict:
    payload = {"component": component, "run_id": run_id, "policy_version": policy_version,
               "issued_at": issued_at, "body": body}
    sig = private_key.sign(_canonical(payload))
    return {"payload": payload, "signature": base64.b64encode(sig).decode("ascii")}


def sign_payload(private_key: Ed25519PrivateKey, payload: dict) -> str:
    """Sign an arbitrary JSON payload. Returns the base64 signature."""
    return base64.b64encode(private_key.sign(_canonical(payload))).decode("ascii")


def verify_payload(public_key: Ed25519PublicKey, payload, signature_b64) -> bool:
    """True only if signature_b64 is a valid signature over exactly this payload."""
    if not isinstance(payload, dict):
        return False
    try:
        sig = base64.b64decode(signature_b64, validate=True)
        public_key.verify(sig, _canonical(payload))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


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
