"""Action ledger. Append-only JSON lines with fsync and a lock file.

Allowed transitions:
  (new)            -> INTENDED
  INTENDED         -> VERIFIED | FAILED | OUTCOME_UNKNOWN
  FAILED           -> INTENDED          (retry, at most max_retries times)
  OUTCOME_UNKNOWN  -> VERIFIED | FAILED (only after reconciliation evidence)
  VERIFIED         -> (terminal)

LIMITATION: the lock file and the JSONL file are local to one machine. Cloud or
multi-machine runs need a shared store with a unique constraint on action_id
before this ledger is used there. Do not run live agents against it until then.
"""
import json
import os
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

TRANSITIONS = {
    None: {"INTENDED"},
    "INTENDED": {"VERIFIED", "FAILED", "OUTCOME_UNKNOWN"},
    "FAILED": {"INTENDED"},
    "OUTCOME_UNKNOWN": {"VERIFIED", "FAILED"},
    "VERIFIED": set(),
}
EVIDENCE_REQUIRED = {"VERIFIED", "FAILED", "OUTCOME_UNKNOWN"}


class Ledger:
    def __init__(self, path: Path, max_retries: int = 2, lock_timeout: float = 10.0):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock_path = self.path.with_name(self.path.name + ".lock")
        self.max_retries = max_retries
        self.lock_timeout = lock_timeout

    @contextmanager
    def _locked(self):
        deadline = time.monotonic() + self.lock_timeout
        while True:
            try:
                fd = os.open(self.lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                break
            except FileExistsError:
                if time.monotonic() > deadline:
                    raise TimeoutError(f"ledger locked: {self.lock_path} (remove only if no run is active)")
                time.sleep(0.05)
        try:
            os.close(fd)
            yield
        finally:
            os.unlink(self.lock_path)

    def _events(self, action_id: str = None) -> list:
        if not self.path.exists():
            return []
        events = [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]
        return [e for e in events if action_id is None or e["action_id"] == action_id]

    def state_of(self, action_id: str):
        events = self._events(action_id)
        return events[-1]["state"] if events else None

    def _transition(self, action_id: str, run_id: str, to: str, evidence: str = "") -> None:
        current = self.state_of(action_id)
        if to not in TRANSITIONS.get(current, set()):
            raise ValueError(f"illegal transition {current} -> {to} for {action_id}")
        if to in EVIDENCE_REQUIRED and not evidence:
            raise ValueError(f"{to} needs evidence (confirmation id, status or screenshot reference)")
        event = {
            "action_id": action_id,
            "run_id": run_id,
            "state": to,
            "evidence": evidence,
            "at": datetime.now(timezone.utc).isoformat(),
        }
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")
            f.flush()
            os.fsync(f.fileno())

    def intend(self, action_id: str, run_id: str) -> None:
        with self._locked():
            if self.state_of(action_id) == "FAILED":
                attempts = len([e for e in self._events(action_id) if e["state"] == "INTENDED"])
                if attempts - 1 >= self.max_retries:
                    raise ValueError(f"retry limit {self.max_retries} reached for {action_id}; escalate")
            self._transition(action_id, run_id, "INTENDED")

    def verify(self, action_id: str, run_id: str, evidence: str) -> None:
        with self._locked():
            self._transition(action_id, run_id, "VERIFIED", evidence)

    def fail(self, action_id: str, run_id: str, evidence: str) -> None:
        with self._locked():
            self._transition(action_id, run_id, "FAILED", evidence)

    def mark_unknown(self, action_id: str, run_id: str, evidence: str) -> None:
        with self._locked():
            self._transition(action_id, run_id, "OUTCOME_UNKNOWN", evidence)
