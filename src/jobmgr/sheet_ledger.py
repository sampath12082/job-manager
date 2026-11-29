"""Action ledger stored in a Google Sheet tab ("Ledger" in Job_Tracker).

STATUS: NOT A SAFE LOCK. Policy ledger.transactional is false, so the gate blocks every
side-effect action while this ledger is the only record. This module is kept so the
protocol can be tested and reviewed. It is not to be used to authorise a send or an apply.

Why it is unsafe: Google Sheets has no compare-and-set. Run A can append, read back and see
only its own row, then act. Run B can append before A's row is visible to it, read back, see
only its own row, and also act. Both act. Reads are not guaranteed to reflect a write made
a moment earlier, so "first row wins" cannot be proven.

The intended replacement is sql/ledger.sql: one row per action_id, a primary key, and
conditional UPDATE statements that check the row count.

Protocol as implemented (for reference):
  1. A run appends an INTENDED row for its action_id.
  2. It reads the tab back. The first INTENDED row after the last FAILED row owns the action.
  3. Only the owner may write VERIFIED, FAILED or OUTCOME_UNKNOWN. Evidence must be typed:
     "<kind>:<reference>" where kind is one of EVIDENCE_KINDS.
"""
import re
from datetime import datetime, timezone

COLUMNS = ["action_id", "run_id", "state", "evidence", "at_utc"]
EVIDENCE_KINDS = ("portal_confirmation", "gmail_thread", "screenshot", "sent_list", "naukri_history")
_EVIDENCE = re.compile(r"^(" + "|".join(EVIDENCE_KINDS) + r"):\S.*$")
TRANSACTIONAL = False  # documented above; the policy file must agree before any side effect


class ConflictError(RuntimeError):
    """Another run owns this action, or the transition is not allowed. The caller stops and writes nothing more."""


def valid_evidence(evidence: str) -> bool:
    return bool(evidence) and _EVIDENCE.match(evidence) is not None


def _summarise(events: list):
    """Return (state, owner_run_id) for one action's rows in sheet order."""
    state, owner = None, None
    for e in events:
        s = e["state"]
        if s == "INTENDED":
            if owner is None and state in (None, "FAILED"):
                owner, state = e["run_id"], "INTENDED"
        elif s == "FAILED":
            state, owner = "FAILED", None
        elif s in ("VERIFIED", "OUTCOME_UNKNOWN"):
            state = s  # owner is kept
    return state, owner


class SheetLedger:
    def __init__(self, append_row, read_rows, max_retries: int = 2):
        self._append = append_row
        self._read = read_rows
        self.max_retries = max_retries

    def _events(self, action_id: str) -> list:
        return [r for r in self._read() if r.get("action_id") == action_id]

    def _row(self, action_id, run_id, state, evidence=""):
        return {
            "action_id": action_id,
            "run_id": run_id,
            "state": state,
            "evidence": evidence,
            "at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        }

    def state_and_owner(self, action_id: str):
        return _summarise(self._events(action_id))

    def intend(self, action_id: str, run_id: str) -> None:
        events = self._events(action_id)
        state, _ = _summarise(events)
        if state not in (None, "FAILED"):
            raise ConflictError(f"{action_id} is already {state}; not intending it again")
        if state == "FAILED":
            intents = [e for e in events if e["state"] == "INTENDED"]
            if len(intents) - 1 >= self.max_retries:
                raise ConflictError(f"retry limit {self.max_retries} reached for {action_id}; escalate")
        self._append(self._row(action_id, run_id, "INTENDED"))
        _, owner = _summarise(self._events(action_id))
        if owner != run_id:
            raise ConflictError(f"{action_id} was intended first by {owner}; this run stops")

    def _check_evidence(self, evidence: str) -> None:
        if not valid_evidence(evidence):
            raise ValueError(
                f"evidence must be '<kind>:<reference>' with kind in {EVIDENCE_KINDS}; got {evidence!r}")

    def _owned_write(self, action_id, run_id, to, evidence):
        self._check_evidence(evidence)
        state, owner = _summarise(self._events(action_id))
        if state == "OUTCOME_UNKNOWN":
            pass  # any run may reconcile, with typed evidence
        elif state == "INTENDED" and owner == run_id:
            pass
        else:
            raise ConflictError(f"{run_id} does not own {action_id} (state={state}, owner={owner})")
        self._append(self._row(action_id, run_id, to, evidence))

    def verify(self, action_id: str, run_id: str, evidence: str) -> None:
        self._owned_write(action_id, run_id, "VERIFIED", evidence)

    def fail(self, action_id: str, run_id: str, evidence: str) -> None:
        self._owned_write(action_id, run_id, "FAILED", evidence)

    def mark_unknown(self, action_id: str, run_id: str, evidence: str) -> None:
        self._check_evidence(evidence)
        state, owner = _summarise(self._events(action_id))
        if state != "INTENDED" or owner != run_id:
            raise ConflictError(f"{run_id} cannot mark {action_id} unknown (state={state}, owner={owner})")
        self._append(self._row(action_id, run_id, "OUTCOME_UNKNOWN", evidence))
