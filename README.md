# job-manager

Code-level controls for the job-search agents (JOB, LINKEDIN, MANAGER). The Google Sheet tracker stays the system of record. This repo holds the rules the agents must pass before they act.

## Layout

- `policy/policy.v1.json`: the single versioned policy (outreach switch, caps, fit gate, score bands, quality gates, allowed and forbidden actions).
- `src/jobmgr/contracts.py`: typed IDs (`run_id`, `task_id`, `action_id`) that every write carries.
- `src/jobmgr/policy_gate.py`: deny-by-default gate. Unconfigured caps fail closed.
- `src/jobmgr/schema.py`: tracker row validation against the live headers. Empty or drifted headers block the write.
- `src/jobmgr/ledger.py`: append-only ledger with INTENDED, VERIFIED, FAILED and OUTCOME_UNKNOWN states. Duplicate intents are blocked.
- `tests/`: unit tests for each control.

## Run the tests

    cd job-manager
    PYTHONPATH=src python -m unittest discover -s tests -v

No third-party packages are needed (Python 3.9+).

## Rules the code enforces

1. Withdrawing or editing a sent invitation is always denied.
2. Any cap set to `null` denies the action until the value is set from the Strategy tab.
3. Applied needs portal confirmation. Otherwise the status stays pending.
4. A verified outcome needs evidence (confirmation ID, status or screenshot reference).
5. A recorded `action_id` cannot be intended twice. An OUTCOME_UNKNOWN action is checked against external state before any retry.

## Open items

- Daily caps and the pending-invitation ceiling are `null` in `policy.v1.json`. Set them from the Strategy tab before any live run.
- The agents still run from scheduled prompts. Wiring them to call this code is a separate step.
