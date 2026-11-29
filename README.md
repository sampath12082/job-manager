# job-manager

Code-level controls for the job-search agents (JOB, LINKEDIN, MANAGER). The Google Sheet tracker stays the system of record. This code is the gate an agent must pass before it sends, applies or writes.

**Status: NOT connected to the scheduled agents, and NOT protecting them.** The live agents run their own prompts and do not call this code. The LINKEDIN routine (`trig_01FzZXu2xFpfJ3m6fU21BgFA`) and the JOB routine (`trig_01DvGZZ9k8cPVFo6Hv3Jqogq`) are enabled. As configured, they can send messages and invitations, submit applications and change portal profiles outside this gate. Treat both as unprotected until the owner pauses them manually or their live action paths are verified to call the gate and ledger. This repo does not pause them, and no one has verified their live paths.

## Scheduled-agent runtime (as verified)

From the scheduled-task configuration on 29 Nov 2026:

- The routines are Claude-hosted remote sessions. None is bound to a computer (`folders_state` NONE).
- Region, host and instance count are not exposed. Treat the agents as possibly running on different hosts.
- Each run starts a fresh session (`persist_session` false). Runs share state only through the Google Sheet tracker.

Consequence: SQLite is not shared storage for these agents.

## Storage choice

| Runtime | Storage | Status |
|---|---|---|
| One local process on one host | SQLite on local disk | Implemented and tested here. Single writer. |
| Several hosts, or host unknown | Shared store with conditional writes (for example DynamoDB, or the provider equivalent) | Not provisioned. Needs owner authorization and a decision on the paid service. |

Single-host SQLite limits:
- Keep the database on local disk, never on a network share.
- One writer host. Two hosts writing to one file is unsafe.
- The caller sets a busy timeout on the connection (tests use 10 seconds). A write that cannot get the lock fails. It is not retried silently.
- Back up with the SQLite online backup API or `sqlite3 .backup`, not by copying the file while a write is open. The backup procedure is documented, not tested.
- Nothing here opens a database port or a tunnel.

Until a shared store is authorized, cloud-hosted side effects stay blocked. SQLite does not protect agents on separate cloud hosts.

## Layout

- `policy/policy.v1.json` (v1.5.0): LinkedIn authorization record (status `unverified`; auto-send flags false), outreach switch, ledger switch, caps, application and consent settings, evidence kinds, score bands, quality gates, allowed and forbidden actions, `attestation.trusted_key_sha256` (the SHA-256 of the raw Ed25519 public key generated 30 Nov 2026; the key file is not yet on any host), and `claims_hold` (people-management years held).
- `policy/schemas/applications.v1.json`: expected Applications header contract (25 columns, A to Y).
- `src/jobmgr/policy_source.py`: the only policy source the gate uses. `load_protected_policy()` takes no arguments. It reads `policy/policy.v1.json` at a fixed path next to the package, checks the file's location (not a symlink, regular, root-owned, not group- or world-writable, parent directory likewise), compares the raw bytes with `POLICY_SHA256` held in code, and validates the schema against the fail-closed rules (required holds and forbidden and side-effect actions, caps no higher than the ceilings, consent and coverage floors, no high score band allowing direct apply). Any failure raises `PolicyUnavailable`, and every public decision is refused.
- `src/jobmgr/policy_gate.py`: deny-by-default gate. The public entry points are `decide(ctx, usage, facts=None)`, `decide_mark_applied(portal_confirmed)`, `score_band(score)` and `quality_outcome(score, critical_failures)`. None accepts a policy, a path, a key, a pin or a trust object. Facts cannot supply any of them. The gate loads the policy through `policy_source` and the verifying key through the shipped trust root (fixed path, pin from policy, root-owned check). Side effects need the ledger switch, a signed ledger attestation reporting healthy, a signed schema attestation reporting a match, both bound to the run and policy version, and a `claim_text` that breaches no active held claim. Any exception in trust or verification denies the action. Applications also need a trusted consent source and a `VerifiedConsent` issued by the store.
- `src/jobmgr/gate_auth.py`: authenticated decision endpoint logic. Per-agent HMAC-SHA256 over method, path, timestamp, nonce and body hash; 300 s freshness; single-use nonces in SQLite; keys from the root-owned `/etc/jobmgr/agent_keys.json`. Fail closed on any error. No network listener yet.
- `src/jobmgr/usage_ledger.py`: gate-owned counts for caps (invitations and messages per local day, pending invitations, applications). Read and reserved in one IMMEDIATE transaction with the decision. The caller's `usage` field is ignored.
- `src/jobmgr/gate_server.py`: HTTPS server for `POST /decide`. Binds to 127.0.0.1 by default. TLS 1.2 or later, with the handshake on each accepted connection. Max body 64 KB. Refuses to start if the agent key file is missing or unsafe. Methods other than POST get 405, other paths 404, missing Content-Length 411, oversized body 413. The firewall rule is not opened and no routine is wired.
- `src/jobmgr/claims.py`: held-claim check on the text a side-effect action would emit. A hold is released only by a release record signed with the trusted key.
- `src/jobmgr/attestation.py`: Ed25519 attestations for ledger and schema checks. The trust root is a fixed path (`/etc/jobmgr/attestation_public_key.pem`), a pinned SHA-256 of the raw key, and an ownership check (file and directory root-owned, not symlinks, not group- or world-writable). Any failed check raises `TrustedKeyUnavailable`, and the gate fails closed.
- `src/jobmgr/evidence.py`: evidence verifier, scoped to one action. Resolvers receive the expected `ActionScope` (action type, target, account) and must echo the scope they checked. A result for another scope is rejected. Absence (`not_found`) is accepted only from kinds marked authoritative (portal confirmation, Gmail thread, Sent list, Naukri history). Screenshots are never authoritative for absence.
- `src/jobmgr/transactional_ledger.py`: atomic claim and conditional transitions over any DB-API connection. Each action records its scope at claim time. `complete()` writes VERIFIED only on a resolving result for that scope. `fail()` writes FAILED only on an authoritative absence result for that scope. Everything else is OUTCOME_UNKNOWN. `reconcile()` leaves OUTCOME_UNKNOWN only with the same proofs. Each state change writes an audit row in the same transaction.
- `src/jobmgr/consent.py`: consent store. `grant_signed()` accepts consent only with an owner Ed25519 signature over application, scope, grantor and dates. When an owner key is configured, the unsigned `grant()` is refused. No owner key is deployed.
- `src/jobmgr/schema_check.py`: compares a live header capture with the contract and names each drift.
- `src/jobmgr/schema.py`, `contracts.py`: row validation and typed IDs.
- `src/jobmgr/sheet_ledger.py`, `ledger.py`: earlier ledgers kept for review and tests. Not safe locks. Not used for side effects.
- `sql/ledger.sql`: SQL Server proposal. Not deployed; not tested.
- `tests/`: 215 unit tests. `helpers.py` holds `load_policy_file_for_tests`, a test-only reader with no location, pin or schema checks. Production code never imports it, and a test scans `src/` to prove it. `helpers.py` holds shared setup. `fixtures/live_capture_applications_headers.json` is the 29 Nov 2026 live read.

## Run the tests

    cd job-manager
    PYTHONPATH=src python -m unittest discover -s tests -v

Stdlib plus `cryptography`, Python 3.9+. All tests use local SQLite files and temporary key files. No test touches Google, Gmail, LinkedIn, Naukri or a database server. The ownership tests run as any user. If run as root, the ownership test hands its temp file to uid 65534 first.

## What is enforced (in this code)

1. Withdrawing, editing or resending a sent invitation is denied. Credential, CAPTCHA and OTP actions are denied.
2. Side effects (invitation, message, apply, resume upload, portal update) are denied unless: ledger switch true, a verified signed ledger attestation reporting healthy, and a verified signed schema attestation reporting a match. Both are bound to this run and policy version and captured within their freshness windows. The trust root must pass its checks and match the pin.
3. Invitations and messages also need the outreach switch ON and the matching auto-send flag true. The shipped policy has both flags false, and no key is pinned, so the gate denies every side effect.
4. Caps set to null, or missing usage counts, deny the action.
5. Applications need a trusted consent source (`consent_source` = `verified_store`) and a `VerifiedConsent` issued by the store for this application, scope and date, from an approved grantor.
6. Applications also need verified answers, JD coverage of at least 70%, a priority-3 score (75 to 84), and the daily cap.
7. VERIFIED needs a resolver to confirm the action for the exact recorded scope. Otherwise the action is OUTCOME_UNKNOWN.
8. FAILED needs an authoritative resolver to confirm absence for the exact recorded scope. Otherwise the action is OUTCOME_UNKNOWN.
9. OUTCOME_UNKNOWN blocks retry. Only reconciliation with the same proofs can leave it.
10. Failed actions can be retried at most twice. VERIFIED is terminal.
11. Every ledger change has an audit row in the same transaction. If the audit insert fails, the state change rolls back (failure-injection tests). A refused change writes no audit row.
12. Side-effect actions need `claim_text`. The gate denies the action if that text breaches an active held claim (`claims.check_output`). This is enforced at the gate only, on text the caller supplies.

## Audit guarantee (exact wording)

The audit table is application-level append-only. The application never issues UPDATE or DELETE against it, and SQLite triggers refuse those statements. This is NOT tamper-proof. Anyone who can alter the database file, drop the triggers or change the schema can change the history. Nothing here detects that.

## Authorization, provenance and holds

- **LinkedIn auto-send: NOT verified.** The owner's chat message of 29 Nov 2026 is recorded in this conversation, but search of chat history did not return it. The Google Drive CAREER_SOURCE_OF_TRUTH document has a 29 Nov "OWNER DECISIONS" section that says "LinkedIn messages and connection requests send automatically within the outreach switch (owner, 29 Nov 2026)." That is a candidate original source. The owner must confirm it as their authorization. Until then the flags stay false.
- **People management years: HELD (configured and gate-enforced, not enforced at the prompt or output boundary).** The gate denies side-effect actions whose `claim_text` contains the held figure in a management context. A hold is released only by a release record signed with the trusted key (component `claim_release`, naming the claim, approved value, policy version, corrected source, Approved Claims row, approver and date). Editing `status` in the policy does not release it. Shipped policy: no release record, so the hold is active. Source: the 8.8-year figure is in the owner-decisions section of the source document (29 Nov 2026). The same document's screening-answers section still says 8 years. The Claims tab has no approved row for either. Per `claims_hold` in the policy, neither figure may be used in prompts, profiles, applications or outreach until the source is corrected and the Claims tab holds an approved row. The live agent prompts still contain 8.8 years. That is a live-prompt problem this repo cannot change.
- **Caps.** Daily invitations 5 and pending ceiling 40 from the Strategy tab INVITE PACING directive (21 Nov 2026). Daily messages 5 and daily applications 10 are judgment calls.

## Limitations

- **Live agents are not protected.** The LINKEDIN and JOB routines are enabled and can act outside this code. Neither is verified to call the gate or the ledger.
- **No shared store is provisioned.** SQLite here does not protect agents on separate hosts. Cloud side effects stay blocked until a shared conditional-write store is authorized and tested against the real provider.
- **The SQL Server path is not tested.** `sql/ledger.sql` is a proposal. No SQL Server was reachable from the test environment.
- **The trust root is not deployed.** No file exists at `/etc/jobmgr/attestation_public_key.pem`, and no signing service exists. The gate fails closed. The owner must install a root-owned key, pin its fingerprint in policy, and keep the private key in a signing service the agents cannot read. The checks run at load time only (a file replaced afterwards is not detected). They also prove nothing if the agents run as root or can write the directory. Nothing here verifies those conditions in the live runtime.
- **Held-claim enforcement is partial.** The gate checks only the text a caller passes as `claim_text`. The agent layer could emit different text, and prompts are not checked at all. This repo has no agent emit path, so the people-management hold is not enforced at the output boundary. That criterion is BLOCKED until such a path exists.
- **Enforcement is code-level only.** Python-private names (`_decide`, `_decide_mark_applied`, `_score_band`, `_quality_outcome`, `_load`) are not a security boundary. Any code in the same process can import or call them, and any code that can edit the module can remove the checks. The tests use them and `mock.patch` only to inject the policy and trust for test cases. Protecting the source tree, the policy file, the trust root and the process that runs the gate is a deployment control this repo does not enforce.
- **The policy file is protected only at load time.** The pin, location and schema checks run when the policy is read. A file replaced in an unprotected deployment is caught by the pin on the next load, but the repo does not deploy a root-owned, read-only policy tree. Until it does, the policy source is not protected at runtime.
- **Resolvers are not wired.** Gmail, Naukri, portal and Sent-list lookups belong to the agent layer. Until they exist, nothing can be marked completed or failed. Every outcome is OUTCOME_UNKNOWN.
- **The owner consent keypair is not generated.** Applications stay blocked.
- **Tracker writes are not implemented here.** The schema check protects writes that do not exist yet in this code.
- **Quality evaluators are not implemented.** Score bands and quality outcomes are mapped by code only.
