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

What it does not do:
  - It cannot prove who called grant(). Any code with database access can call it. A trusted
    source needs an owner-only channel (for example a protected sheet range that only the owner
    can edit, or an approval service the owner signs into). That channel does not exist yet.
"""
from dataclasses import dataclass
from typing import Optional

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
    def __init__(self, connect, approved_grantors, scope: str = "apply"):
        self._connect = connect
        self.approved_grantors = tuple(approved_grantors)
        self.scope = scope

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

    def grant(self, application_id: str, grantor: str, granted_at: str, expires_at: str,
              owner_evidence: str) -> None:
        if grantor not in self.approved_grantors:
            raise ConflictError(f"grantor '{grantor}' is not an approved grantor")
        if not owner_evidence.startswith(OWNER_EVIDENCE_PREFIX) or len(owner_evidence) <= len(OWNER_EVIDENCE_PREFIX):
            raise ValueError("consent needs owner evidence 'owner_message:<reference>'")
        if not (granted_at <= expires_at):
            raise ValueError("expires_at must not be before granted_at")
        try:
            self._exec("INSERT INTO consent_grant (application_id, scope, grantor, granted_at, expires_at, "
                       "evidence_ref) VALUES (?, ?, ?, ?, ?, ?)",
                       (application_id, self.scope, grantor, granted_at, expires_at, owner_evidence))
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
