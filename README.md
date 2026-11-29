# job-manager

Code-level controls for the job-search agents (JOB, LINKEDIN, MANAGER). The Google Sheet tracker stays the system of record. This code is the gate an agent must pass before it sends, applies or writes.

**Status: not connected to the scheduled agents. Every account or application side effect is denied.** No transactional store is deployed, no trusted consent source exists, and no evidence resolver is wired. See the evaluation in `REVIEW.md`.

## Layout

- `policy/policy.v1.json` (v1.4.0): LinkedIn authorization record (status unverified; auto-send flags false), outreach switch and flags, ledger switch, caps, application and consent settings, evidence kinds, score bands, quality gates, allowed and forbidden actions.
- `policy/schemas/applications.v1.json`: expected Applications header contract (25 columns, A to Y).
- `src/jobmgr/policy_gate.py`: deny-by-default gate. Side effects need the ledger switch, a healthy ledger attestation, and a recent matching schema check. Applications also need a trusted consent source and a VerifiedConsent issued by the store.
- `src/jobmgr/transactional_ledger.py`: atomic claim and conditional transitions over any DB-API connection. Tested with sqlite3 (10 concurrent threads, one winner). Completion requires a resolving evidence reference. `health_check()` produces the attestation.
- `src/jobmgr/consent.py`: consent store. Grants need an approved grantor and owner-message evidence. Lookups are exact on application, scope and date. Nothing deployed calls it yet.
- `src/jobmgr/evidence.py`: evidence verifier. No resolvers are wired, so every reference is unverifiable and completion records OUTCOME_UNKNOWN.
- `src/jobmgr/schema_check.py`: compares a live header capture with the contract and names each drift.
- `src/jobmgr/schema.py`, `contracts.py`: row validation and typed IDs.
- `src/jobmgr/attestation.py`: Ed25519-signed ledger and schema attestations, bound to run_id, policy_version and component, 30-minute freshness.
- `src/jobmgr/consent.py`: `grant_signed()` accepts consent only with an owner signature when an owner public key is configured.
- `src/jobmgr/sheet_ledger.py`, `ledger.py`: earlier ledgers kept for review and tests. Not safe locks. Not used for side effects.
- `sql/ledger.sql`: SQL Server proposal. Not deployed; not tested.
- `tests/`: 119 unit tests (run the command below for the current count). `helpers.py` holds shared test setup. `fixtures/live_capture_applications_headers.json` is the 29 Nov 2026 live read.

## Run the tests

    cd job-manager
    PYTHONPATH=src python -m unittest discover -s tests -v

Stdlib only, Python 3.9+. Nothing connects to Google, Gmail, LinkedIn, Naukri or any database server.

## What is enforced

1. Withdrawing, editing or resending a sent invitation is denied. Credential, CAPTCHA and OTP actions are denied.
2. Side effects (invitation, message, apply, resume upload, portal update) are denied unless: policy ledger switch is true, a healthy attestation from the live connection is supplied, and a schema check that matches the contract was captured within 12 hours.
3. Invitations and messages also need the outreach switch ON and the matching auto-send flag true.
4. Caps set to null, or missing usage counts, deny the action.
5. Applications need a trusted consent source (`consent_source` = `verified_store`), and a VerifiedConsent issued by the store for this application, scope and date, from an approved grantor.
6. Applications also need verified answers, JD coverage of at least 70%, a priority-3 score (75 to 84), and the daily cap.
7. Completion needs evidence that resolves through a verifier. Otherwise the action is OUTCOME_UNKNOWN, which blocks retry until reconciled.
8. Failed actions can be retried at most twice. VERIFIED is terminal.

## Authorization and provenance

- **LinkedIn auto-send.** Owner's own chat message, 29 Nov 2026: "let linkedin send automatically. lets override this." and "do not withdraw any invitation, this is final. only notify if anything needs to withdraw." Corroborated by the Strategy tab OUTREACH SWITCH = ON, read live on 29 Nov 2026. The sending itself stays blocked by the side-effect gate.
- **Caps.** Daily invitations 5 and pending ceiling 40 from the Strategy tab INVITE PACING directive (21 Nov 2026). Daily messages 5 and daily applications 10 are judgment calls.
- **People management 8.8 years.** Owner message, 29 Nov 2026, and the Strategy tab SAVED ANSWERS and EXPERIENCE FIGURES OVERRIDE rows.

## Limitations

- **No transactional store is live.** The adapter is tested only against sqlite3. The SQL Server path (pyodbc) is not tested because the test environment cannot reach the database host.
- **The gate trusts its inputs.** It checks the attestation and schema objects it receives. It cannot prove the agent layer ran the real health check or schema read on each run.
- **No trusted consent source exists.** Anyone with database access can call `grant()`. An owner-only channel is needed, such as a protected sheet range that only the owner can edit. Until then, applications are blocked.
- **No evidence resolver is wired.** Gmail, Naukri, portal and Sent-list lookups belong to the agent layer. Until they are wired, nothing can be marked completed.
- **Tracker writes are not implemented here.** The schema check protects writes that do not exist yet in this code.
- **Quality evaluators are not implemented.** Score bands and quality outcomes are mapped by code only.
