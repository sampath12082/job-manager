"""Transactional action ledger over a DB-API 2.0 connection.

Atomic claim: action_id is the PRIMARY KEY, so a second INSERT for the same action fails
inside the database. Transitions are conditional UPDATEs ("WHERE run_id = ? AND state = ?")
and the row count must be exactly 1, otherwise the caller is refused.

Tested here with sqlite3 (file database, many threads). The same SQL, with the same ?
placeholders, is intended for SQL Server through pyodbc. That adapter is NOT tested in this
repo because no SQL Server is reachable from the test environment. Until it is, the live
store is considered unavailable and side effects stay blocked.

Completion needs proof: complete() writes VERIFIED only when the EvidenceVerifier confirms
the reference. Anything else is recorded as OUTCOME_UNKNOWN. reconcile() is the only way out
of OUTCOME_UNKNOWN.
"""
import uuid
from datetime import datetime, timezone

from .evidence import VERIFIED as EV_VERIFIED, EvidenceVerifier, parse

EVIDENCE_KINDS = ("portal_confirmation", "gmail_thread", "screenshot", "sent_list", "naukri_history")
STATES = ("INTENDED", "VERIFIED", "FAILED", "OUTCOME_UNKNOWN")

CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS job_ledger (
    action_id   TEXT PRIMARY KEY NOT NULL,
    run_id      TEXT NOT NULL,
    state       TEXT NOT NULL CHECK (state IN ('INTENDED', 'VERIFIED', 'FAILED', 'OUTCOME_UNKNOWN')),
    attempts    INTEGER NOT NULL DEFAULT 1,
    evidence    TEXT,
    updated_utc TEXT NOT NULL
)
"""


class ConflictError(RuntimeError):
    """Claim, transition or reconciliation refused. The caller must stop and write nothing more."""


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _typed_evidence_ok(evidence: str) -> bool:
    kind, ref = parse(evidence or "")
    return kind in EVIDENCE_KINDS and bool(ref)


class TransactionalLedger:
    def __init__(self, connect, verifier: EvidenceVerifier = None, max_retries: int = 2):
        """connect: zero-argument function returning a new DB-API connection to the same database."""
        self._connect = connect
        self.verifier = verifier or EvidenceVerifier()
        self.max_retries = max_retries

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

    def state(self, action_id: str):
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute("SELECT state, run_id, attempts, evidence FROM job_ledger WHERE action_id = ?",
                        (action_id,))
            row = cur.fetchone()
        finally:
            conn.close()
        if row is None:
            return None
        return {"state": row[0], "run_id": row[1], "attempts": row[2], "evidence": row[3]}

    def claim(self, action_id: str, run_id: str) -> None:
        try:
            self._exec("INSERT INTO job_ledger (action_id, run_id, state, attempts, evidence, updated_utc) "
                       "VALUES (?, ?, 'INTENDED', 1, NULL, ?)", (action_id, run_id, _now()))
        except Exception as exc:
            # DB-API drivers raise their own IntegrityError (sqlite3, pyodbc); match by class name.
            if type(exc).__name__ == "IntegrityError":
                owner = self.state(action_id)
                raise ConflictError(f"{action_id} already claimed (state={owner and owner['state']}, "
                                    f"run={owner and owner['run_id']})") from exc
            raise

    def retry(self, action_id: str, run_id: str) -> None:
        rc, _ = self._exec(
            "UPDATE job_ledger SET state = 'INTENDED', run_id = ?, attempts = attempts + 1, updated_utc = ? "
            "WHERE action_id = ? AND state = 'FAILED' AND attempts < ?",
            (run_id, _now(), action_id, self.max_retries + 1))
        if rc != 1:
            raise ConflictError(f"retry refused for {action_id}: not FAILED, or retry limit reached")

    def _owned_transition(self, action_id, run_id, to, evidence):
        rc, _ = self._exec(
            "UPDATE job_ledger SET state = ?, evidence = ?, updated_utc = ? "
            "WHERE action_id = ? AND run_id = ? AND state = 'INTENDED'",
            (to, evidence, _now(), action_id, run_id))
        if rc != 1:
            raise ConflictError(f"{run_id} does not own {action_id} in INTENDED; transition to {to} refused")

    def fail(self, action_id: str, run_id: str, evidence: str) -> None:
        if not _typed_evidence_ok(evidence):
            raise ValueError("fail needs typed evidence 'kind:reference'")
        self._owned_transition(action_id, run_id, "FAILED", evidence)

    def complete(self, action_id: str, run_id: str, evidence: str) -> str:
        """Write VERIFIED only if the evidence resolves. Otherwise OUTCOME_UNKNOWN. Returns the state written."""
        if not _typed_evidence_ok(evidence):
            raise ValueError("complete needs typed evidence 'kind:reference'")
        result = self.verifier.verify(evidence)
        if result.status == EV_VERIFIED:
            self._owned_transition(action_id, run_id, "VERIFIED", evidence)
            return "VERIFIED"
        self._owned_transition(action_id, run_id, "OUTCOME_UNKNOWN",
                               f"{evidence} | {result.status}: {result.detail}")
        return "OUTCOME_UNKNOWN"

    def reconcile(self, action_id: str, run_id: str, to: str, evidence: str) -> None:
        """Leave OUTCOME_UNKNOWN only after checking external state. VERIFIED needs a resolving reference."""
        if not _typed_evidence_ok(evidence):
            raise ValueError("reconcile needs typed evidence 'kind:reference'")
        if to == "VERIFIED":
            if self.verifier.verify(evidence).status != EV_VERIFIED:
                raise ConflictError("cannot reconcile to VERIFIED: evidence does not resolve")
        elif to != "FAILED":
            raise ValueError("reconcile target must be VERIFIED or FAILED")
        rc, _ = self._exec(
            "UPDATE job_ledger SET state = ?, evidence = ?, updated_utc = ? "
            "WHERE action_id = ? AND state = 'OUTCOME_UNKNOWN'",
            (to, f"{evidence} | reconciled by {run_id}", _now(), action_id))
        if rc != 1:
            raise ConflictError(f"{action_id} is not OUTCOME_UNKNOWN; reconcile refused")

    def mark_unknown(self, action_id: str, run_id: str, observed: str) -> None:
        if not observed:
            raise ValueError("mark_unknown needs what was observed")
        self._owned_transition(action_id, run_id, "OUTCOME_UNKNOWN", observed)

    def health_check(self) -> dict:
        """Exercise the real database: a claim, a duplicate claim that must fail, and a transition.
        Returns an attestation the gate can check. Writes one probe row."""
        probe = f"__probe__{uuid.uuid4().hex}"
        checks = {}
        self.claim(probe, "HEALTHCHECK")
        checks["first_claim"] = True
        try:
            self.claim(probe, "HEALTHCHECK-2")
            checks["duplicate_claim_refused"] = False
        except ConflictError:
            checks["duplicate_claim_refused"] = True
        self.fail(probe, "HEALTHCHECK", "screenshot:healthcheck-probe")
        checks["transition_recorded"] = self.state(probe)["state"] == "FAILED"
        healthy = all(checks.values())
        return {"healthy": healthy, "checks": checks, "backend": "dbapi", "checked_at": _now()}
