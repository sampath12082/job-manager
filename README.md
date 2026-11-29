# job-manager

Code-level controls for the job-search agents (JOB, LINKEDIN, MANAGER). The Google Sheet tracker stays the system of record. This repo holds the rules an agent must pass before it acts.

**Status: not wired to the live scheduled agents.** The scheduled prompts do not call this code yet. Do not connect it until the ledger has a shared store (see Limitations).

## Layout

- `policy/policy.v1.json`: the versioned policy (outreach switch and auto-send flags, caps, application rules, score bands, quality gates, allowed and forbidden actions).
- `src/jobmgr/contracts.py`: typed IDs (`run_id`, `task_id`, `action_id`) for every write.
- `src/jobmgr/policy_gate.py`: deny-by-default gate. Enforces the outreach switch, auto-send flags, caps, usage counts, and application consent, verified answers, JD coverage and score band. Also maps scores to bands and quality outcomes.
- `src/jobmgr/schema.py`: tracker row validation. Rejects unknown columns, checks required columns per record type, and blocks writes when live headers are missing or drifted.
- `src/jobmgr/ledger.py`: action ledger with a transition table, fsync, a lock file and a retry limit.
- `tests/`: unit tests for each module (stdlib only, Python 3.9+).

## Run the tests

    cd job-manager
    PYTHONPATH=src python -m unittest discover -s tests -v

## Rules the code enforces

1. Withdrawing or editing a sent invitation is always denied.
2. Invitations and messages are sent only when the outreach switch is ON and the matching `auto_send_*` flag is true. Setting either to off returns the system to draft-only.
3. Any cap set to `null` denies the action. Missing or incomplete usage counts also deny capped actions.
4. Direct application needs recorded owner consent, verified required answers, JD must-have coverage at or above 70%, and an interview score in the priority-3 band (75 to 84).
5. Applied needs portal confirmation. Manual submissions stay pending until confirmed.
6. A verified or failed outcome needs evidence. VERIFIED is terminal.
7. An OUTCOME_UNKNOWN action can only move to VERIFIED or FAILED with reconciliation evidence. A FAILED action can be retried at most twice.

## Decisions to confirm

- **Auto-send is on.** This follows the 29 Nov owner decision ("let linkedin send automatically"). The earlier drafts-only rule is overridden. Switch the flags in the policy file to revert.
- **Caps are set.** Daily invitations 5 and pending ceiling 40 come from the Strategy tab INVITE PACING directive. Daily messages 5 and daily applications 10 are judgment calls, recorded in the policy file.
- **Manual status is `Manually-Applied`** (corrected spelling).

## Limitations

- **Ledger lives in the Google Sheet.** The ledger is the `Ledger` tab in Job_Tracker, which every run can already reach. `src/jobmgr/sheet_ledger.py` uses a "first intent row wins" protocol: a run writes INTENDED, reads the tab back, and proceeds only if its row is the first open one. Rows are only appended, never inserted, sorted or edited.
- **The sheet has no transactions.** Two runs writing in the same instant are settled by row order on read-back. That is enough for a few scheduled runs a day. If runs ever write in parallel, move the ledger to a SQL Server table with a unique key on `action_id`.
- `src/jobmgr/ledger.py` is a local-file version kept for tests only. Do not use it for live runs.
- A stale lock file (from a crashed run) must be removed by hand after confirming no run is active.
- The gate checks policy rules. It does not evaluate scores or resume quality. Those come from the evaluator layer.
- Quality evaluators and the scoring model are not implemented here.
