"""Action ledger stored in a Google Sheet tab ("Ledger" in Job_Tracker).

The sheet is already the shared record that every run can reach, so the ledger lives there.
This module does not call Google itself. The caller passes two functions:
  append_row(row: dict)   appends one row at the bottom of the tab
  read_rows() -> list     returns every ledger row in sheet order (header excluded)

Protocol ("first intent row wins"):
  1. A run appends an INTENDED row for its action_id.
  2. It reads the tab back. Among rows for that action_id, the first INTENDED row
     after the last FAILED row owns the action.
  3. Only the owner may write VERIFIED, FAILED or OUTCOME_UNKNOWN for that action.
     A run that does not own it stops and writes nothing more.

Rules the sheet must follow: rows are only appended, never inserted, sorted or deleted,
and a row is never edited after it is written.

LIMITATION: the sheet has no transactions or unique keys. Two runs writing in the same
instant are resolved by sheet row order after both reads. This is strong enough for
a few scheduled runs a day. If the agents ever run many writes in parallel, move the
ledger to a database table with a unique key on action_id.
"""
from datetime import datetime, timezone

COLUMNS = ["action_id", "run_id", "state", "evidence", "at_utc"]
TERMINAL = {"VERIFIED"}


class ConflictError(RuntimeError):
    """Another run owns this action. The caller must stop and write nothing for it."""


def _summarise(events: list):
    """Return (state, owner_run_id) for one action's rows in sheet order."""
    state, owner = None, None
    for e in events:
        s = e["state"]
        if s == "INTENDED":
            if owner is None and state in (None, "FAILED"):
                owner, state = e["run_id"], "INTENDED"
            # any later INTENDED row while an owner exists is a loser and is ignored
        elif s == "FAILED":
            state, owner = "FAILED", None
        elif s in ("VERIFIED", "OUTCOME_UNKNOWN"):
            state = s  # owner is kept: the same run must act, or a reconciler after UNKNOWN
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
        # read back: only the owner of the open window proceeds
        _, owner = _summarise(self._events(action_id))
        if owner != run_id:
            raise ConflictError(f"{action_id} was intended first by {owner}; this run stops")

    def _owned_write(self, action_id, run_id, to, evidence):
        if not evidence:
            raise ValueError(f"{to} needs evidence (confirmation id, status or screenshot reference)")
        state, owner = _summarise(self._events(action_id))
        if state == "OUTCOME_UNKNOWN":
            pass  # any run may reconcile, but only with evidence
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
        state, owner = _summarise(self._events(action_id))
        if state != "INTENDED" or owner != run_id:
            raise ConflictError(f"{run_id} cannot mark {action_id} unknown (state={state}, owner={owner})")
        self._append(self._row(action_id, run_id, "OUTCOME_UNKNOWN", evidence))
