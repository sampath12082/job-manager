# job-manager

Code-level controls for the job-search agents (JOB, LINKEDIN, MANAGER). The Google Sheet tracker stays the system of record. This code is the gate an agent must pass before it sends, applies or writes.

**Status: not wired to the scheduled agents, and side effects are blocked in code.** The policy sets `ledger.transactional` to false, so the gate denies every send, apply, resume upload and portal-profile update until a transactional ledger is live.

## Layout

- `policy/policy.v1.json`: versioned policy (v1.2.0): outreach switch and auto-send flags, ledger switch, caps, application and consent rules, evidence kinds, score bands, quality gates, allowed and forbidden actions.
- `src/jobmgr/contracts.py`: typed IDs `run_id`, `task_id`, `action_id`, validated on creation.
- `src/jobmgr/policy_gate.py`: deny-by-default gate, in this order: forbidden and allowed lists; transactional ledger; usage counts; outreach switch and auto-send flags; caps; for applications, a dated consent record, verified answers, JD coverage, score band and daily cap.
- `src/jobmgr/schema.py`: tracker row validation. Rejects unknown columns, checks required columns per record type, fails closed on empty or drifted headers.
- `src/jobmgr/sheet_ledger.py`: ledger in the Job_Tracker `Ledger` tab. **Not a safe lock.** Kept for review and tests.
- `src/jobmgr/ledger.py`: local-file ledger, tests only.
- `sql/ledger.sql`: proposed transactional ledger (SQL Server). Not deployed.
- `tests/`: unit tests, including `test_live_headers.py` checked against the live Applications headers (fixture in `tests/fixtures/`).

## Run the tests

    cd job-manager
    PYTHONPATH=src python -m unittest discover -s tests -v

57 tests, stdlib only, Python 3.9+.

## Rules the code enforces

1. Withdrawing, editing or resending a sent invitation is always denied.
2. Every side-effect action is denied while `ledger.transactional` is false.
3. Invitations and messages need the outreach switch ON and the matching `auto_send_*` flag true.
4. Any cap set to null, or missing usage counts, denies the action (fail closed).
5. Direct application needs a consent record that names this application, was granted by an approved grantor, covers the `apply` scope, and is in effect on the supplied date. It also needs verified answers, JD must-have coverage of at least 70%, and a priority-3 score (75 to 84), and must be under the daily cap.
6. Applied needs portal confirmation. Manual submissions stay pending.
7. Terminal and unknown-outcome writes need typed evidence: `kind:reference`, where kind is one of portal_confirmation, gmail_thread, screenshot, sent_list, naukri_history.
8. A failed action can be retried at most twice. VERIFIED is terminal.

## Decisions and provenance

| Decision | Source |
|---|---|
| LinkedIn invitations and messages send automatically | Owner message, 29 Nov 2026: "let linkedin send automatically. lets override this." Strategy tab OUTREACH SWITCH = ON and REFERRALS row ("Sampath does NOT need to approve outreach") |
| Invitations are never withdrawn | Owner message, 29 Nov 2026: "do not withdraw any invitation, this is final" |
| Daily invitations 5; pending ceiling 40 | Strategy tab INVITE PACING (Manager, 21 Nov 2026) |
| Daily messages 5; daily applications 10 | My judgment, recorded in the policy file |
| People management 8.8 years; total 20 years | Owner message, 29 Nov 2026: "from 2018 - yes it is 8.8 years." Strategy tab SAVED ANSWERS and EXPERIENCE FIGURES OVERRIDE (29 Nov) |
| Manual status `Manually-Applied` | Owner message, 29 Nov 2026, asking for the correct spelling |

## Limitations

- **Side effects are off.** The gate blocks them until `sql/ledger.sql` (or another transactional store) is live and the policy sets `ledger.transactional` to true. This is deliberate.
- **The Google Sheet ledger is not a lock.** Sheets has no compare-and-set, and reads are not guaranteed to show a write made a moment earlier. Two runs can both act. The `sheet_ledger.py` tests check the ordering rule only.
- **The SQL design is not deployed.** The agents must be able to reach the database host over a network path they are allowed to use. This has not been checked.
- **Consent is recorded by the caller.** The gate checks the record it receives. Nothing yet writes consent records from a verified source, such as an owner message logged in the Manager tab.
- **Quality evaluators are not implemented.** Score bands and quality outcomes are mapped by code, but nothing here scores a job or a resume.
