"""Durable action ledger. Append-only JSON lines.

States: INTENDED -> VERIFIED | FAILED | OUTCOME_UNKNOWN.
An action_id may be intended once. A retry of an OUTCOME_UNKNOWN action must check
external state first and must never submit blindly.
"""
import json
from datetime import datetime, timezone
from pathlib import Path

STATES = {"INTENDED", "VERIFIED", "FAILED", "OUTCOME_UNKNOWN"}


class Ledger:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _events(self) -> list:
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def state_of(self, action_id: str):
        state = None
        for e in self._events():
            if e["action_id"] == action_id:
                state = e["state"]
        return state

    def _append(self, action_id: str, state: str, run_id: str, evidence: str = "") -> None:
        if state not in STATES:
            raise ValueError(f"unknown state {state}")
        event = {
            "action_id": action_id,
            "run_id": run_id,
            "state": state,
            "evidence": evidence,
            "at": datetime.now(timezone.utc).isoformat(),
        }
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")

    def intend(self, action_id: str, run_id: str) -> None:
        if self.state_of(action_id) is not None:
            raise ValueError(f"action {action_id} already recorded; duplicate blocked")
        self._append(action_id, "INTENDED", run_id)

    def verify(self, action_id: str, run_id: str, evidence: str) -> None:
        if self.state_of(action_id) != "INTENDED":
            raise ValueError(f"cannot verify {action_id} from state {self.state_of(action_id)}")
        if not evidence:
            raise ValueError("verification needs evidence (confirmation id, status or screenshot ref)")
        self._append(action_id, "VERIFIED", run_id, evidence)

    def fail(self, action_id: str, run_id: str, evidence: str) -> None:
        self._append(action_id, "FAILED", run_id, evidence)

    def mark_unknown(self, action_id: str, run_id: str, evidence: str) -> None:
        self._append(action_id, "OUTCOME_UNKNOWN", run_id, evidence)
