import threading
import unittest

from jobmgr.evidence import EvidenceResult, EvidenceVerifier
from jobmgr.transactional_ledger import ConflictError, TransactionalLedger

from helpers import sqlite_connector, temp_dir


def verifier_that(status="verified"):
    return EvidenceVerifier({
        "portal_confirmation": lambda ref: EvidenceResult(status, f"checked {ref}"),
        "gmail_thread": lambda ref: EvidenceResult(status, f"checked {ref}"),
        "screenshot": lambda ref: EvidenceResult(status, f"checked {ref}"),
        "sent_list": lambda ref: EvidenceResult(status, f"checked {ref}"),
        "naukri_history": lambda ref: EvidenceResult(status, f"checked {ref}"),
    })


class TransactionalLedgerTests(unittest.TestCase):
    def setUp(self):
        self.dir = temp_dir()
        self.connect = sqlite_connector(self.dir.name)
        self.ledger = TransactionalLedger(self.connect, verifier=verifier_that("verified"), max_retries=2)
        self.ledger.install()

    def tearDown(self):
        self.dir.cleanup()

    # --- atomic claims -------------------------------------------------
    def test_claim_then_duplicate_claim_refused(self):
        self.ledger.claim("invite-1", "RUN-A")
        with self.assertRaises(ConflictError):
            self.ledger.claim("invite-1", "RUN-B")
        self.assertEqual(self.ledger.state("invite-1")["run_id"], "RUN-A")

    def test_concurrent_claims_exactly_one_winner(self):
        # Ten threads, each with its own connection to the same database file, race for one action.
        results = []
        barrier = threading.Barrier(10)

        def attempt(i):
            ledger = TransactionalLedger(self.connect, verifier=verifier_that())
            barrier.wait()
            try:
                ledger.claim("race-1", f"RUN-{i}")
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
        self.ledger.claim("apply-2", "RUN-A")
        with self.assertRaises(ConflictError):
            self.ledger.fail("apply-2", "RUN-B", "screenshot:x")
        self.assertEqual(self.ledger.state("apply-2")["state"], "INTENDED")

    # --- completion needs proof ----------------------------------------
    def test_complete_with_resolving_evidence_is_verified(self):
        self.ledger.claim("invite-3", "RUN-A")
        self.assertEqual(self.ledger.complete("invite-3", "RUN-A", "sent_list:row-9"), "VERIFIED")
        self.assertEqual(self.ledger.state("invite-3")["state"], "VERIFIED")

    def test_complete_with_unresolvable_evidence_is_unknown_not_verified(self):
        ledger = TransactionalLedger(self.connect, verifier=EvidenceVerifier())  # no resolver wired
        ledger.claim("invite-4", "RUN-A")
        self.assertEqual(ledger.complete("invite-4", "RUN-A", "sent_list:row-9"), "OUTCOME_UNKNOWN")
        self.assertIn("unverifiable", self.ledger.state("invite-4")["evidence"])

    def test_complete_with_not_found_evidence_is_unknown(self):
        ledger = TransactionalLedger(self.connect, verifier=verifier_that("not_found"))
        ledger.claim("invite-5", "RUN-A")
        self.assertEqual(ledger.complete("invite-5", "RUN-A", "gmail_thread:nothing"), "OUTCOME_UNKNOWN")

    def test_untyped_evidence_rejected(self):
        self.ledger.claim("invite-6", "RUN-A")
        with self.assertRaises(ValueError):
            self.ledger.complete("invite-6", "RUN-A", "sent")

    # --- unknown outcomes block retry until reconciled ------------------
    def test_unknown_blocks_retry_until_reconciled(self):
        self.ledger.claim("submit-7", "RUN-A")
        self.ledger.mark_unknown("submit-7", "RUN-A", "screenshot:timeout")
        with self.assertRaises(ConflictError):
            self.ledger.retry("submit-7", "RUN-B")
        with self.assertRaises(ConflictError):
            self.ledger.claim("submit-7", "RUN-B")

    def test_reconcile_to_verified_needs_resolving_evidence(self):
        self.ledger.claim("submit-8", "RUN-A")
        self.ledger.mark_unknown("submit-8", "RUN-A", "screenshot:timeout")
        bad = TransactionalLedger(self.connect, verifier=verifier_that("not_found"))
        with self.assertRaises(ConflictError):
            bad.reconcile("submit-8", "RUN-B", "VERIFIED", "portal_confirmation:app-1")
        self.ledger.reconcile("submit-8", "RUN-B", "VERIFIED", "portal_confirmation:app-1")
        self.assertEqual(self.ledger.state("submit-8")["state"], "VERIFIED")

    def test_reconcile_refused_when_not_unknown(self):
        self.ledger.claim("submit-9", "RUN-A")
        with self.assertRaises(ConflictError):
            self.ledger.reconcile("submit-9", "RUN-B", "FAILED", "screenshot:x")

    # --- retries -------------------------------------------------------
    def test_retry_only_from_failed_and_limited(self):
        self.ledger.claim("apply-10", "RUN-1")
        self.ledger.fail("apply-10", "RUN-1", "screenshot:err-1")
        self.ledger.retry("apply-10", "RUN-2")
        self.ledger.fail("apply-10", "RUN-2", "screenshot:err-2")
        self.ledger.retry("apply-10", "RUN-3")
        self.ledger.fail("apply-10", "RUN-3", "screenshot:err-3")
        with self.assertRaises(ConflictError):
            self.ledger.retry("apply-10", "RUN-4")
        self.assertEqual(self.ledger.state("apply-10")["attempts"], 3)

    def test_retry_refused_when_not_failed(self):
        self.ledger.claim("apply-11", "RUN-1")
        with self.assertRaises(ConflictError):
            self.ledger.retry("apply-11", "RUN-2")

    # --- health check ---------------------------------------------------
    def test_health_check_passes_on_real_database(self):
        report = self.ledger.health_check()
        self.assertTrue(report["healthy"], report)
        self.assertTrue(report["checks"]["duplicate_claim_refused"])

    def test_health_check_fails_when_database_unreachable(self):
        def broken():
            raise RuntimeError("cannot connect")
        ledger = TransactionalLedger(broken, verifier=verifier_that())
        with self.assertRaises(RuntimeError):
            ledger.health_check()


if __name__ == "__main__":
    unittest.main()
