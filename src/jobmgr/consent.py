"""Owner consent for applications: a store, and the only object the gate accepts as consent.

STATUS: NO TRUSTED CONSENT SOURCE IS DEPLOYED. policy applications.consent_source is "none",
so the gate denies every application. This module is the mechanism that a trusted source
would use. It is not a control on its own.

What the mechanism does:
  - grant() writes a consent row only if the grantor is on the approved list and the owner
    evidence is an owner message reference (owner_message:<id>).
  - lookup() returns a VerifiedConsent only for an exact application_id and scope, with the
    supplied date inside granted_at..expires_at.
  - The gate accepts only VerifiedConsent objects that lookup() issued. A dict is refused.
  - With an owner public key configured, grant() is refused. Consent can only be recorded by
    grant_signed(), which verifies an Ed25519 signature made with the owner's private key over
    the exact application, scope, grantor and dates.

What it does not do:
  - The private key must stay with the owner (never in the repo, the sheet, or the agent's
    environment). Generating and holding that key is an owner action and is a deployment blocker.
  - Without a configured owner key, the store falls back to unsigned grants and is not a trusted source.
"""
import base64
import hashlib
from dataclasses import dataclass
from typing import Optional

from cryptography.exceptions import InvalidSignature

from .transactional_ledger import ConflictError

_ISSUER = object()  # identity marker: only lookup() below sets it. Guardrail, not a security boundary.
OWNER_EVIDENCE_PREFIX = "owner_message:"

CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS consent_grant (
    application_id TEXT NOT NULL,
    scope          TEXT NOT NULL,
    grantor        TEXT NOT NULL,
    granted_at     TEXT NOT NULL,
    expires_at     TEXT NOT NULL,
    evidence_ref   TEXT NOT NULL,
    PRIMARY KEY (application_id, scope)
)
"""


def grant_payload(application_id: str, scope: str, grantor: str, granted_at: str, expires_at: str) -> bytes:
    """Canonical bytes the owner signs. Field order and separators are fixed."""
    return "\n".join(["jobmgr-consent-v1", application_id, scope, grantor, granted_at, expires_at]).encode("utf-8")


@dataclass(frozen=True)
class VerifiedConsent:
    application_id: str
    scope: str
    grantor: str
    granted_at: str
    expires_at: str
    evidence_ref: str
    _issued_by: object = None

    def is_issued(self) -> bool:
        return self._issued_by is _ISSUER


class ConsentStore:
    def __init__(self, connect, approved_grantors, scope: str = "apply", owner_public_key=None):
        """owner_public_key: an Ed25519 public key. When set, grant() is refused and consent can
        only be recorded with grant_signed(), which needs a signature made by the owner's private key."""
        self._connect = connect
        self.approved_grantors = tuple(approved_grantors)
        self.scope = scope
        self._owner_key = owner_public_key

    def _exec(self, sql, params=()):
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute(sql, params)
            rowcount = cur.rowcount
            conn.commit()
            return rowcount, cur
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def install(self):
        self._exec(CREATE_TABLE)

    def grant_signed(self, application_id: str, grantor: str, granted_at: str, expires_at: str,
                     signature_b64: str) -> None:
        """Record consent only if the owner's Ed25519 signature over the grant verifies."""
        if self._owner_key is None:
            raise ConflictError("no owner public key configured; signed grants are not available")
        payload = grant_payload(application_id, self.scope, grantor, granted_at, expires_at)
        try:
            self._owner_key.verify(base64.b64decode(signature_b64, validate=True), payload)
        except (InvalidSignature, ValueError, TypeError) as exc:
            raise ConflictError("owner signature does not verify for this grant") from exc
        evidence = OWNER_EVIDENCE_PREFIX + "signed:" + hashlib.sha256(payload + signature_b64.encode()).hexdigest()[:16]
        self._insert(application_id, grantor, granted_at, expires_at, evidence)

    def grant(self, application_id: str, grantor: str, granted_at: str, expires_at: str,
              owner_evidence: str) -> None:
        """Unsigned grant. Refused when an owner public key is configured."""
        if self._owner_key is not None:
            raise ConflictError("owner public key configured: use grant_signed(), not grant()")
        if grantor not in self.approved_grantors:
            raise ConflictError(f"grantor '{grantor}' is not an approved grantor")
        if not owner_evidence.startswith(OWNER_EVIDENCE_PREFIX) or len(owner_evidence) <= len(OWNER_EVIDENCE_PREFIX):
            raise ValueError("consent needs owner evidence 'owner_message:<reference>'")
        if not (granted_at <= expires_at):
            raise ValueError("expires_at must not be before granted_at")
        self._insert(application_id, grantor, granted_at, expires_at, owner_evidence)

    def _insert(self, application_id, grantor, granted_at, expires_at, evidence):
        try:
            self._exec("INSERT INTO consent_grant (application_id, scope, grantor, granted_at, expires_at, "
                       "evidence_ref) VALUES (?, ?, ?, ?, ?, ?)",
                       (application_id, self.scope, grantor, granted_at, expires_at, evidence))
        except Exception as exc:
            if type(exc).__name__ == "IntegrityError":
                raise ConflictError(f"consent already recorded for {application_id}") from exc
            raise

    def lookup(self, application_id: str, today: Optional[str]) -> Optional[VerifiedConsent]:
        if not today:
            return None
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT application_id, scope, grantor, granted_at, expires_at, evidence_ref FROM consent_grant "
                "WHERE application_id = ? AND scope = ? AND granted_at <= ? AND expires_at >= ?",
                (application_id, self.scope, today, today))
            row = cur.fetchone()
        finally:
            conn.close()
        if row is None:
            return None
        return VerifiedConsent(*row, _issued_by=_ISSUER)
