"""Transactional action ledger over a DB-API 2.0 connection.

Atomic claim: action_id is the PRIMARY KEY, so a second INSERT for the same action fails
inside the database. Transitions are conditional UPDATEs ("WHERE run_id = ? AND state = ?")
and the row count must be exactly 1, otherwise the caller is refused.

Each action has a scope (action type, target, account) recorded at claim time. Evidence is only
accepted for that exact scope (see evidence.py).

  * complete() writes VERIFIED only if a resolver confirms the action happened for this scope.
    Anything else is OUTCOME_UNKNOWN.
  * fail() writes FAILED only if an AUTHORITATIVE resolver confirms the action did NOT happen for
    this scope (NOT_FOUND). Anything else is OUTCOME_UNKNOWN. Retry is only possible from FAILED.
  * reconcile() is the only way out of OUTCOME_UNKNOWN, with the same proofs.

Audit: every state change writes one row to job_ledger_audit in the same transaction. If the
audit insert fails, the state change rolls back. Triggers refuse UPDATE and DELETE on the audit
table. This is application-level append-only, NOT tamper-proof: anyone who can alter the database
file, drop the triggers or change the schema can change the history.

Tested here with sqlite3 (local file, many threads). The SQL Server adapter is NOT written or
tested here. No SQL Server is reachable from the test environment, so the live store is treated
as unavailable and side effects stay blocked.
"""
import uuid
from datetime import datetime, timezone

from .evidence import NOT_FOUND as EV_NOT_FOUND, VERIFIED as EV_VERIFIED, ActionScope, EvidenceVerifier, parse

EVIDENCE_KINDS = ("portal_confirmation", "gmail_thread", "screenshot", "sent_list", "naukri_history")
STATES = ("INTENDED", "VERIFIED", "FAILED", "OUTCOME_UNKNOWN")

CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS job_ledger (
    action_id   TEXT PRIMARY KEY NOT NULL,
    run_id      TEXT NOT NULL,
    state       TEXT NOT NULL CHECK (state IN ('INTENDED', 'VERIFIED', 'FAILED', 'OUTCOME_UNKNOWN')),
    attempts    INTEGER NOT NULL DEFAULT 1,
    evidence    TEXT,
    updated_utc TEXT NOT NULL,
    action_type TEXT,
    target      TEXT,
    account     TEXT
)
"""

CREATE_AUDIT = """
CREATE TABLE IF NOT EXISTS job_ledger_audit (
    audit_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    action_id   TEXT NOT NULL,
    run_id      TEXT NOT NULL,
    event       TEXT NOT NULL,
    from_state  TEXT,
    to_state    TEXT NOT NULL,
    evidence    TEXT,
    at_utc      TEXT NOT NULL
)
"""
CREATE_AUDIT_GUARDS = [
    "CREATE TRIGGER IF NOT EXISTS job_ledger_audit_no_update BEFORE UPDATE ON job_ledger_audit "
    "BEGIN SELECT RAISE(ABORT, 'job_ledger_audit is append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS job_ledger_audit_no_delete BEFORE DELETE ON job_ledger_audit "
    "BEGIN SELECT RAISE(ABORT, 'job_ledger_audit is append-only'); END",
]
AUDIT_INSERT = ("INSERT INTO job_ledger_audit (action_id, run_id, event, from_state, to_state, evidence, at_utc) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)")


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
        self._exec(CREATE_AUDIT)
        for guard in CREATE_AUDIT_GUARDS:
            self._exec(guard)

    def _guarded(self, update_sql, update_params, event, action_id, run_id, from_state, to_state, evidence):
        """Run one conditional UPDATE and its audit row in one transaction.
        Rows changed must be exactly 1, or nothing is written and the rowcount is returned."""
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute(update_sql, update_params)
            rc = cur.rowcount
            if rc == 1:
                cur.execute(AUDIT_INSERT, (action_id, run_id, event, from_state, to_state, evidence, _now()))
                conn.commit()
            else:
                conn.rollback()
            return rc
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def audit(self, action_id: str):
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute("SELECT event, from_state, to_state, run_id, evidence FROM job_ledger_audit "
                        "WHERE action_id = ? ORDER BY audit_id", (action_id,))
            rows = cur.fetchall()
        finally:
            conn.close()
        return [{"event": r[0], "from": r[1], "to": r[2], "run_id": r[3], "evidence": r[4]} for r in rows]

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

    def scope(self, action_id: str):
        """The ActionScope recorded at claim time, or None if no scope was recorded."""
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute("SELECT action_type, target, account FROM job_ledger WHERE action_id = ?", (action_id,))
            row = cur.fetchone()
        finally:
            conn.close()
        if row is None or row[0] is None or row[1] is None or row[2] is None:
            return None
        return ActionScope(row[0], row[1], row[2])

    def claim(self, action_id: str, run_id: str, scope: ActionScope = None) -> None:
        if scope is not None and not isinstance(scope, ActionScope):
            raise ValueError("scope must be an ActionScope")
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute("INSERT INTO job_ledger (action_id, run_id, state, attempts, evidence, updated_utc, "
                        "action_type, target, account) VALUES (?, ?, 'INTENDED', 1, NULL, ?, ?, ?, ?)",
                        (action_id, run_id, _now(),
                         scope.action_type if scope else None,
                         scope.target if scope else None,
                         scope.account if scope else None))
            cur.execute(AUDIT_INSERT, (action_id, run_id, "claim", None, "INTENDED", None, _now()))
            conn.commit()
        except Exception as exc:
            conn.rollback()
            # DB-API drivers raise their own IntegrityError (sqlite3, pyodbc); match by class name.
            if type(exc).__name__ == "IntegrityError":
                owner = self.state(action_id)
                raise ConflictError(f"{action_id} already claimed (state={owner and owner['state']}, "
                                    f"run={owner and owner['run_id']})") from exc
            raise
        finally:
            conn.close()

    def retry(self, action_id: str, run_id: str) -> None:
        rc = self._guarded(
            "UPDATE job_ledger SET state = 'INTENDED', run_id = ?, attempts = attempts + 1, updated_utc = ? "
            "WHERE action_id = ? AND state = 'FAILED' AND attempts < ?",
            (run_id, _now(), action_id, self.max_retries + 1),
            "retry", action_id, run_id, "FAILED", "INTENDED", None)
        if rc != 1:
            raise ConflictError(f"retry refused for {action_id}: not FAILED, or retry limit reached")

    def _owned_transition(self, action_id, run_id, to, evidence):
        rc = self._guarded(
            "UPDATE job_ledger SET state = ?, evidence = ?, updated_utc = ? "
            "WHERE action_id = ? AND run_id = ? AND state = 'INTENDED'",
            (to, evidence, _now(), action_id, run_id),
            to.lower(), action_id, run_id, "INTENDED", to, evidence)
        if rc != 1:
            raise ConflictError(f"{run_id} does not own {action_id} in INTENDED; transition to {to} refused")

    @staticmethod
    def _unknown_reason(evidence, result_status, detail):
        return f"{evidence} | {result_status}: {detail}"

    def fail(self, action_id: str, run_id: str, evidence: str) -> str:
        """Write FAILED only if an authoritative resolver confirms the action did not happen for this
        action's scope. Otherwise record OUTCOME_UNKNOWN (no retry). Returns the state written."""
        if not _typed_evidence_ok(evidence):
            raise ValueError("fail needs typed evidence 'kind:reference'")
        scope = self.scope(action_id)
        if scope is None:
            result_status, detail = "unverifiable", "no action scope recorded at claim"
        else:
            result = self.verifier.verify(evidence, scope)
            result_status, detail = result.status, result.detail
            if result.status == EV_NOT_FOUND:
                self._owned_transition(action_id, run_id, "FAILED", f"{evidence} | absence confirmed")
                return "FAILED"
        self._owned_transition(action_id, run_id, "OUTCOME_UNKNOWN",
                               self._unknown_reason(evidence, result_status, detail))
        return "OUTCOME_UNKNOWN"

    def complete(self, action_id: str, run_id: str, evidence: str) -> str:
        """Write VERIFIED only if the evidence resolves for this action's scope. Otherwise OUTCOME_UNKNOWN."""
        if not _typed_evidence_ok(evidence):
            raise ValueError("complete needs typed evidence 'kind:reference'")
        scope = self.scope(action_id)
        if scope is None:
            result_status, detail = "unverifiable", "no action scope recorded at claim"
        else:
            result = self.verifier.verify(evidence, scope)
            result_status, detail = result.status, result.detail
            if result.status == EV_VERIFIED:
                self._owned_transition(action_id, run_id, "VERIFIED", evidence)
                return "VERIFIED"
        self._owned_transition(action_id, run_id, "OUTCOME_UNKNOWN",
                               self._unknown_reason(evidence, result_status, detail))
        return "OUTCOME_UNKNOWN"

    def reconcile(self, action_id: str, run_id: str, to: str, evidence: str) -> None:
        """Leave OUTCOME_UNKNOWN only with an action-specific proof:
        VERIFIED needs the action to resolve for its scope. FAILED needs an authoritative resolver to
        confirm absence for its scope. Anything else is refused and the action stays OUTCOME_UNKNOWN."""
        if not _typed_evidence_ok(evidence):
            raise ValueError("reconcile needs typed evidence 'kind:reference'")
        if to not in ("VERIFIED", "FAILED"):
            raise ValueError("reconcile target must be VERIFIED or FAILED")
        scope = self.scope(action_id)
        if scope is None:
            raise ConflictError(f"cannot reconcile {action_id}: no action scope recorded at claim")
        result = self.verifier.verify(evidence, scope)
        if to == "VERIFIED" and result.status != EV_VERIFIED:
            raise ConflictError(f"cannot reconcile to VERIFIED: {result.status}: {result.detail}")
        if to == "FAILED" and result.status != EV_NOT_FOUND:
            raise ConflictError(f"cannot reconcile to FAILED: absence not confirmed "
                                f"({result.status}: {result.detail})")
        note = f"{evidence} | reconciled by {run_id}"
        rc = self._guarded(
            "UPDATE job_ledger SET state = ?, evidence = ?, updated_utc = ? "
            "WHERE action_id = ? AND state = 'OUTCOME_UNKNOWN'",
            (to, note, _now(), action_id),
            "reconcile", action_id, run_id, "OUTCOME_UNKNOWN", to, note)
        if rc != 1:
            raise ConflictError(f"{action_id} is not OUTCOME_UNKNOWN; reconcile refused")

    def mark_unknown(self, action_id: str, run_id: str, observed: str) -> None:
        if not observed:
            raise ValueError("mark_unknown needs what was observed")
        self._owned_transition(action_id, run_id, "OUTCOME_UNKNOWN", observed)

    def health_check(self) -> dict:
        """Exercise the real database: a claim, a duplicate claim that must fail, and a transition to
        OUTCOME_UNKNOWN. Writes probe rows that stay in the table (they are not deleted)."""
        probe = f"__probe__{uuid.uuid4().hex}"
        checks = {}
        self.claim(probe, "HEALTHCHECK")
        checks["first_claim"] = True
        try:
            self.claim(probe, "HEALTHCHECK-2")
            checks["duplicate_claim_refused"] = False
        except ConflictError:
            checks["duplicate_claim_refused"] = True
        self.mark_unknown(probe, "HEALTHCHECK", "healthcheck probe")
        checks["transition_recorded"] = self.state(probe)["state"] == "OUTCOME_UNKNOWN"
        checks["audit_recorded"] = [e["event"] for e in self.audit(probe)] == ["claim", "outcome_unknown"]
        healthy = all(checks.values())
        return {"healthy": healthy, "checks": checks, "backend": "dbapi", "checked_at": _now()}
