import threading
import unittest

from jobmgr.evidence import ActionScope, EvidenceResult, EvidenceVerifier
from jobmgr.transactional_ledger import ConflictError, TransactionalLedger

from helpers import sqlite_connector, temp_dir

SCOPE = ActionScope("apply", "job-123", "acct-sampath")
OTHER_TARGET = ActionScope("apply", "job-999", "acct-sampath")
OTHER_ACCOUNT = ActionScope("apply", "job-123", "acct-other")
KINDS = ("portal_confirmation", "gmail_thread", "screenshot", "sent_list", "naukri_history")
AUTHORITATIVE = ("portal_confirmation", "gmail_thread", "sent_list", "naukri_history")


def resolver(status, *, echo_scope=None, raises=False):
    """A resolver that reports `status` and echoes the scope it was asked about (or a fixed scope)."""
    def fn(ref, scope):
        if raises:
            raise OSError("resolver unreachable")
        return EvidenceResult(status, f"checked {ref}", scope=echo_scope or scope)
    return fn


def verifier(status="verified", *, echo_scope=None, raises=False, authoritative=AUTHORITATIVE):
    return EvidenceVerifier({k: resolver(status, echo_scope=echo_scope, raises=raises) for k in KINDS},
                            authoritative=authoritative)


class TransactionalLedgerTests(unittest.TestCase):
    def setUp(self):
        self.dir = temp_dir()
        self.connect = sqlite_connector(self.dir.name)
        self.ledger = TransactionalLedger(self.connect, verifier=verifier("verified"), max_retries=2)
        self.ledger.install()

    def tearDown(self):
        self.dir.cleanup()

    # --- atomic claims -------------------------------------------------
    def test_claim_then_duplicate_claim_refused(self):
        self.ledger.claim("invite-1", "RUN-A", SCOPE)
        with self.assertRaises(ConflictError):
            self.ledger.claim("invite-1", "RUN-B", SCOPE)
        self.assertEqual(self.ledger.state("invite-1")["run_id"], "RUN-A")

    def test_scope_recorded_at_claim(self):
        self.ledger.claim("scope-1", "RUN-A", SCOPE)
        self.assertEqual(self.ledger.scope("scope-1"), SCOPE)
        self.ledger.claim("scope-2", "RUN-A")
        self.assertIsNone(self.ledger.scope("scope-2"))

    def test_concurrent_claims_exactly_one_winner(self):
        results = []
        barrier = threading.Barrier(10)

        def attempt(i):
            ledger = TransactionalLedger(self.connect, verifier=verifier())
            barrier.wait()
            try:
                ledger.claim("race-1", f"RUN-{i}", SCOPE)
                results.append(("won", i))
            except ConflictError:
                results.append(("lost", i))

        threads = [threading.Thread(target=attempt, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sum(1 for r in results if r[0] == "won"), 1, results)
        self.assertEqual(sum(1 for r in results if r[0] == "lost"), 9, results)

    def test_non_owner_cannot_transition(self):
        self.ledger.claim("apply-2", "RUN-A", SCOPE)
        with self.assertRaises(ConflictError):
            self.ledger.fail("apply-2", "RUN-B", "sent_list:none")
        self.assertEqual(self.ledger.state("apply-2")["state"], "INTENDED")

    # --- completion needs proof for the exact scope --------------------
    def test_complete_with_resolving_evidence_is_verified(self):
        self.ledger.claim("invite-3", "RUN-A", SCOPE)
        self.assertEqual(self.ledger.complete("invite-3", "RUN-A", "sent_list:row-9"), "VERIFIED")
        self.assertEqual(self.ledger.state("invite-3")["state"], "VERIFIED")

    def test_complete_with_unresolvable_evidence_is_unknown_not_verified(self):
        ledger = TransactionalLedger(self.connect, verifier=EvidenceVerifier())  # no resolver wired
        ledger.claim("invite-4", "RUN-A", SCOPE)
        self.assertEqual(ledger.complete("invite-4", "RUN-A", "sent_list:row-9"), "OUTCOME_UNKNOWN")
        self.assertIn("unverifiable", self.ledger.state("invite-4")["evidence"])

    def test_complete_with_evidence_for_other_target_is_unknown(self):
        ledger = TransactionalLedger(self.connect, verifier=verifier("verified", echo_scope=OTHER_TARGET))
        ledger.claim("invite-4b", "RUN-A", SCOPE)
        self.assertEqual(ledger.complete("invite-4b", "RUN-A", "sent_list:row-9"), "OUTCOME_UNKNOWN")
        self.assertIn("different action scope", self.ledger.state("invite-4b")["evidence"])

    def test_complete_without_recorded_scope_is_unknown(self):
        self.ledger.claim("invite-4c", "RUN-A")
        self.assertEqual(self.ledger.complete("invite-4c", "RUN-A", "sent_list:row-9"), "OUTCOME_UNKNOWN")
        self.assertIn("no action scope", self.ledger.state("invite-4c")["evidence"])

    def test_complete_with_not_found_evidence_is_unknown(self):
        ledger = TransactionalLedger(self.connect, verifier=verifier("not_found"))
        ledger.claim("invite-5", "RUN-A", SCOPE)
        self.assertEqual(ledger.complete("invite-5", "RUN-A", "gmail_thread:nothing"), "OUTCOME_UNKNOWN")

    def test_untyped_evidence_rejected(self):
        self.ledger.claim("invite-6", "RUN-A", SCOPE)
        with self.assertRaises(ValueError):
            self.ledger.complete("invite-6", "RUN-A", "sent")

    # --- FAILED needs an authoritative absence proof for the exact scope
    def test_fail_with_authoritative_absence_for_exact_scope_is_failed(self):
        ledger = TransactionalLedger(self.connect, verifier=verifier("not_found"))
        ledger.claim("apply-20", "RUN-A", SCOPE)
        self.assertEqual(ledger.fail("apply-20", "RUN-A", "sent_list:no-such-application"), "FAILED")
        self.assertEqual(ledger.state("apply-20")["state"], "FAILED")

    def test_fail_with_non_authoritative_absence_is_unknown(self):
        # A screenshot cannot prove absence, even if the resolver says not_found.
        ledger = TransactionalLedger(self.connect, verifier=verifier("not_found", authoritative=()))
        ledger.claim("apply-21", "RUN-A", SCOPE)
        self.assertEqual(ledger.fail("apply-21", "RUN-A", "screenshot:blank-page"), "OUTCOME_UNKNOWN")
        self.assertIn("not authoritative", self.ledger.state("apply-21")["evidence"])

    def test_fail_with_absence_for_other_target_is_unknown(self):
        ledger = TransactionalLedger(self.connect, verifier=verifier("not_found", echo_scope=OTHER_TARGET))
        ledger.claim("apply-22", "RUN-A", SCOPE)
        self.assertEqual(ledger.fail("apply-22", "RUN-A", "sent_list:unrelated-record"), "OUTCOME_UNKNOWN")
        self.assertIn("different action scope", self.ledger.state("apply-22")["evidence"])

    def test_fail_with_absence_for_other_account_is_unknown(self):
        ledger = TransactionalLedger(self.connect, verifier=verifier("not_found", echo_scope=OTHER_ACCOUNT))
        ledger.claim("apply-23", "RUN-A", SCOPE)
        self.assertEqual(ledger.fail("apply-23", "RUN-A", "portal_confirmation:other-account"), "OUTCOME_UNKNOWN")

    def test_fail_when_resolver_errors_is_unknown_and_blocks_retry(self):
        ledger = TransactionalLedger(self.connect, verifier=verifier(raises=True))
        ledger.claim("apply-24", "RUN-A", SCOPE)
        self.assertEqual(ledger.fail("apply-24", "RUN-A", "sent_list:x"), "OUTCOME_UNKNOWN")
        with self.assertRaises(ConflictError):
            ledger.retry("apply-24", "RUN-B")

    def test_fail_without_recorded_scope_is_unknown(self):
        ledger = TransactionalLedger(self.connect, verifier=verifier("not_found"))
        ledger.claim("apply-25", "RUN-A")
        self.assertEqual(ledger.fail("apply-25", "RUN-A", "sent_list:x"), "OUTCOME_UNKNOWN")

    # --- unknown outcomes block retry until reconciled ------------------
    def test_unknown_blocks_retry_until_reconciled(self):
        self.ledger.claim("submit-7", "RUN-A", SCOPE)
        self.ledger.mark_unknown("submit-7", "RUN-A", "screenshot:timeout")
        with self.assertRaises(ConflictError):
            self.ledger.retry("submit-7", "RUN-B")
        with self.assertRaises(ConflictError):
            self.ledger.claim("submit-7", "RUN-B", SCOPE)

    def test_reconcile_to_verified_needs_resolving_evidence(self):
        self.ledger.claim("submit-8", "RUN-A", SCOPE)
        self.ledger.mark_unknown("submit-8", "RUN-A", "screenshot:timeout")
        bad = TransactionalLedger(self.connect, verifier=verifier("not_found"))
        with self.assertRaises(ConflictError):
            bad.reconcile("submit-8", "RUN-B", "VERIFIED", "portal_confirmation:app-1")
        self.ledger.reconcile("submit-8", "RUN-B", "VERIFIED", "portal_confirmation:app-1")
        self.assertEqual(self.ledger.state("submit-8")["state"], "VERIFIED")

    def test_reconcile_refused_when_not_unknown(self):
        self.ledger.claim("submit-9", "RUN-A", SCOPE)
        with self.assertRaises(ConflictError):
            self.ledger.reconcile("submit-9", "RUN-B", "FAILED", "sent_list:x")

    def test_reconcile_to_failed_needs_authoritative_absence_for_scope(self):
        self.ledger.claim("submit-10", "RUN-A", SCOPE)
        self.ledger.mark_unknown("submit-10", "RUN-A", "screenshot:timeout")
        screenshot_only = TransactionalLedger(self.connect, verifier=verifier("not_found", authoritative=()))
        with self.assertRaises(ConflictError):
            screenshot_only.reconcile("submit-10", "RUN-B", "FAILED", "screenshot:blank")
        wrong_target = TransactionalLedger(self.connect, verifier=verifier("not_found", echo_scope=OTHER_TARGET))
        with self.assertRaises(ConflictError):
            wrong_target.reconcile("submit-10", "RUN-B", "FAILED", "sent_list:unrelated")
        self.assertEqual(self.ledger.state("submit-10")["state"], "OUTCOME_UNKNOWN")
        with self.assertRaises(ConflictError):
            self.ledger.retry("submit-10", "RUN-B")

    def test_reconcile_to_failed_with_authoritative_absence_allows_retry(self):
        self.ledger.claim("submit-11", "RUN-A", SCOPE)
        self.ledger.mark_unknown("submit-11", "RUN-A", "screenshot:timeout")
        proving = TransactionalLedger(self.connect, verifier=verifier("not_found"), max_retries=2)
        proving.reconcile("submit-11", "RUN-B", "FAILED", "sent_list:no-application")
        self.assertEqual(self.ledger.state("submit-11")["state"], "FAILED")
        self.ledger.retry("submit-11", "RUN-C")
        self.assertEqual(self.ledger.state("submit-11")["state"], "INTENDED")

    # --- retries -------------------------------------------------------
    def test_retry_only_from_failed_and_limited(self):
        absent = TransactionalLedger(self.connect, verifier=verifier("not_found"), max_retries=2)
        absent.claim("apply-10", "RUN-1", SCOPE)
        absent.fail("apply-10", "RUN-1", "sent_list:e1")
        absent.retry("apply-10", "RUN-2")
        absent.fail("apply-10", "RUN-2", "sent_list:e2")
        absent.retry("apply-10", "RUN-3")
        absent.fail("apply-10", "RUN-3", "sent_list:e3")
        with self.assertRaises(ConflictError):
            absent.retry("apply-10", "RUN-4")
        self.assertEqual(absent.state("apply-10")["attempts"], 3)

    def test_retry_refused_when_not_failed(self):
        self.ledger.claim("apply-11", "RUN-1", SCOPE)
        with self.assertRaises(ConflictError):
            self.ledger.retry("apply-11", "RUN-2")

    # --- health check ---------------------------------------------------
    def test_health_check_passes_on_real_database(self):
        report = self.ledger.health_check()
        self.assertTrue(report["healthy"], report)
        self.assertTrue(report["checks"]["audit_recorded"])

    def test_health_check_fails_when_database_unreachable(self):
        def broken():
            raise OSError("database unreachable")
        with self.assertRaises(OSError):
            TransactionalLedger(broken, verifier=verifier()).health_check()


class AuditHistoryTests(unittest.TestCase):
    def setUp(self):
        self.dir = temp_dir()
        self.connect = sqlite_connector(self.dir.name)
        self.ledger = TransactionalLedger(self.connect, verifier=verifier("verified"), max_retries=2)
        self.ledger.install()

    def tearDown(self):
        self.dir.cleanup()

    def test_claim_and_transition_each_write_one_audit_row(self):
        self.ledger.claim("a-1", "RUN-1", SCOPE)
        self.ledger.complete("a-1", "RUN-1", "portal_confirmation:abc")
        events = self.ledger.audit("a-1")
        self.assertEqual([e["event"] for e in events], ["claim", "verified"])
        self.assertEqual(events[-1]["to"], "VERIFIED")
        self.assertEqual(events[-1]["evidence"], "portal_confirmation:abc")

    def test_refused_duplicate_claim_writes_no_audit_row(self):
        self.ledger.claim("a-2", "RUN-1", SCOPE)
        with self.assertRaises(ConflictError):
            self.ledger.claim("a-2", "RUN-2", SCOPE)
        self.assertEqual(len(self.ledger.audit("a-2")), 1)

    def test_refused_transition_writes_no_audit_row(self):
        self.ledger.claim("a-3", "RUN-1", SCOPE)
        with self.assertRaises(ConflictError):
            self.ledger.reconcile("a-3", "RUN-OTHER", "FAILED", "sent_list:x")  # not OUTCOME_UNKNOWN
        self.assertEqual([e["event"] for e in self.ledger.audit("a-3")], ["claim"])

    def test_audit_rows_cannot_be_updated_or_deleted_through_sql(self):
        self.ledger.claim("a-4", "RUN-1", SCOPE)
        conn = self.connect()
        try:
            with self.assertRaises(Exception) as up:
                conn.execute("UPDATE job_ledger_audit SET run_id = 'x' WHERE action_id = 'a-4'")
            self.assertIn("append-only", str(up.exception))
            with self.assertRaises(Exception) as de:
                conn.execute("DELETE FROM job_ledger_audit WHERE action_id = 'a-4'")
            self.assertIn("append-only", str(de.exception))
        finally:
            conn.close()
        self.assertEqual(len(self.ledger.audit("a-4")), 1)

    def test_state_and_history_survive_restart(self):
        absent = TransactionalLedger(self.connect, verifier=verifier("not_found"), max_retries=2)
        absent.claim("a-5", "RUN-1", SCOPE)
        absent.fail("a-5", "RUN-1", "sent_list:none")
        restarted = TransactionalLedger(self.connect, verifier=verifier("not_found"), max_retries=2)
        self.assertEqual(restarted.state("a-5")["state"], "FAILED")
        self.assertEqual([e["event"] for e in restarted.audit("a-5")], ["claim", "failed"])
        restarted.retry("a-5", "RUN-2")
        self.assertEqual(restarted.state("a-5")["attempts"], 2)


class _FailingAuditCursor:
    def __init__(self, cur):
        self._cur = cur

    def execute(self, sql, params=()):
        if sql.lstrip().upper().startswith("INSERT INTO JOB_LEDGER_AUDIT"):
            raise OSError("injected audit failure")
        return self._cur.execute(sql, params)

    def __getattr__(self, name):
        return getattr(self._cur, name)


class _FailingAuditConnection:
    def __init__(self, conn):
        self._conn = conn

    def cursor(self):
        return _FailingAuditCursor(self._conn.cursor())

    def __getattr__(self, name):
        return getattr(self._conn, name)


class AuditRollbackTests(unittest.TestCase):
    """Failure injection: the audit insert fails, so the state change must roll back."""

    def setUp(self):
        self.dir = temp_dir()
        self.base = sqlite_connector(self.dir.name)
        self.ledger = TransactionalLedger(self.base, verifier=verifier("not_found"))
        self.ledger.install()
        self.broken = TransactionalLedger(lambda: _FailingAuditConnection(self.base()),
                                          verifier=verifier("not_found"))

    def tearDown(self):
        self.dir.cleanup()

    def test_claim_with_audit_failure_leaves_no_ledger_row(self):
        with self.assertRaises(OSError):
            self.broken.claim("inj-1", "RUN-1", SCOPE)
        self.assertIsNone(self.ledger.state("inj-1"))
        self.assertEqual(self.ledger.audit("inj-1"), [])
        self.ledger.claim("inj-1", "RUN-2", SCOPE)
        self.assertEqual(self.ledger.state("inj-1")["run_id"], "RUN-2")

    def test_fail_with_audit_failure_rolls_back_state(self):
        self.ledger.claim("inj-2", "RUN-1", SCOPE)
        with self.assertRaises(OSError):
            self.broken.fail("inj-2", "RUN-1", "sent_list:none")
        self.assertEqual(self.ledger.state("inj-2")["state"], "INTENDED")
        self.assertEqual([e["event"] for e in self.ledger.audit("inj-2")], ["claim"])

    def test_complete_with_audit_failure_rolls_back_state(self):
        self.ledger.claim("inj-3", "RUN-1", SCOPE)
        with self.assertRaises(OSError):
            self.broken.complete("inj-3", "RUN-1", "portal_confirmation:x")
        self.assertEqual(self.ledger.state("inj-3")["state"], "INTENDED")

    def test_reconcile_with_audit_failure_rolls_back_state(self):
        self.ledger.claim("inj-4", "RUN-1", SCOPE)
        self.ledger.mark_unknown("inj-4", "RUN-1", "screenshot:timeout")
        with self.assertRaises(OSError):
            self.broken.reconcile("inj-4", "RUN-2", "FAILED", "sent_list:none")
        self.assertEqual(self.ledger.state("inj-4")["state"], "OUTCOME_UNKNOWN")


if __name__ == "__main__":
    unittest.main()
