"""Typed identifiers that every agent write must carry.

run_id    one scheduled execution (e.g. JOB-2026-11-29-0800)
task_id   one unit of work inside a run (e.g. scan-naukri)
action_id one side-effecting step (e.g. invite:<linkedin-profile-id>:<run_id>)
"""
from dataclasses import dataclass
import re

_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:_\-.]{2,127}$")


def _check(name: str, value: str) -> str:
    if not isinstance(value, str) or not _ID.match(value):
        raise ValueError(f"invalid {name}: {value!r}")
    return value


@dataclass(frozen=True)
class ActionContext:
    run_id: str
    task_id: str
    action_id: str
    action_type: str
    target_key: str  # company + requisition + role + URL, or LinkedIn profile id

    def __post_init__(self):
        _check("run_id", self.run_id)
        _check("task_id", self.task_id)
        _check("action_id", self.action_id)
        if not self.action_type or not self.target_key:
            raise ValueError("action_type and target_key are required")
