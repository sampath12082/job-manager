import unittest

from jobmgr.evidence import NOT_FOUND, UNVERIFIABLE, VERIFIED, ActionScope, EvidenceResult, EvidenceVerifier, parse

SCOPE = ActionScope("apply", "job-123", "acct-sampath")
OTHER = ActionScope("apply", "job-999", "acct-sampath")


def echo(status, scope_override=None):
    return lambda ref, scope: EvidenceResult(status, f"checked {ref}", scope=scope_override or scope)


class EvidenceTests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(parse("gmail_thread:19c3a0"), ("gmail_thread", "19c3a0"))
        self.assertEqual(parse("sent"), (None, None))
        self.assertEqual(parse("gmail_thread:"), ("gmail_thread", ""))

    def test_action_scope_requires_non_empty_fields(self):
        with self.assertRaises(ValueError):
            ActionScope("apply", "", "acct")
        with self.assertRaises(ValueError):
            ActionScope(" ", "job", "acct")

    def test_no_resolvers_means_unverifiable(self):
        r = EvidenceVerifier().verify("portal_confirmation:998877", SCOPE)
        self.assertEqual(r.status, UNVERIFIABLE)
        self.assertIn("no resolver", r.detail)

    def test_resolver_confirms_for_exact_scope(self):
        v = EvidenceVerifier({"gmail_thread": echo(VERIFIED)})
        self.assertEqual(v.verify("gmail_thread:abc", SCOPE).status, VERIFIED)

    def test_verified_for_other_target_is_rejected(self):
        v = EvidenceVerifier({"gmail_thread": echo(VERIFIED, scope_override=OTHER)})
        r = v.verify("gmail_thread:abc", SCOPE)
        self.assertEqual(r.status, UNVERIFIABLE)
        self.assertIn("different action scope", r.detail)

    def test_missing_scope_is_rejected_before_any_resolver_runs(self):
        calls = []
        v = EvidenceVerifier({"gmail_thread": lambda ref, scope: calls.append(ref) or EvidenceResult(VERIFIED, "")})
        r = v.verify("gmail_thread:abc", None)
        self.assertEqual(r.status, UNVERIFIABLE)
        self.assertEqual(calls, [])

    def test_not_found_from_authoritative_kind_is_accepted_for_exact_scope(self):
        v = EvidenceVerifier({"sent_list": echo(NOT_FOUND)}, authoritative=("sent_list",))
        self.assertEqual(v.verify("sent_list:none", SCOPE).status, NOT_FOUND)

    def test_not_found_from_non_authoritative_kind_is_unverifiable(self):
        v = EvidenceVerifier({"screenshot": echo(NOT_FOUND)}, authoritative=("sent_list",))
        r = v.verify("screenshot:blank", SCOPE)
        self.assertEqual(r.status, UNVERIFIABLE)
        self.assertIn("not authoritative", r.detail)

    def test_not_found_for_other_scope_is_unverifiable(self):
        v = EvidenceVerifier({"sent_list": echo(NOT_FOUND, scope_override=OTHER)}, authoritative=("sent_list",))
        self.assertEqual(v.verify("sent_list:x", SCOPE).status, UNVERIFIABLE)

    def test_resolver_error_is_unverifiable_never_verified(self):
        def boom(ref, scope):
            raise TimeoutError("gmail timed out")
        v = EvidenceVerifier({"gmail_thread": boom})
        r = v.verify("gmail_thread:abc", SCOPE)
        self.assertEqual(r.status, UNVERIFIABLE)
        self.assertIn("TimeoutError", r.detail)

    def test_unknown_status_from_resolver_is_unverifiable(self):
        v = EvidenceVerifier({"screenshot": echo("probably")})
        self.assertEqual(v.verify("screenshot:x", SCOPE).status, UNVERIFIABLE)

    def test_resolver_returning_non_result_is_unverifiable(self):
        v = EvidenceVerifier({"screenshot": lambda ref, scope: "VERIFIED"})
        self.assertEqual(v.verify("screenshot:x", SCOPE).status, UNVERIFIABLE)

    def test_malformed_reference_unverifiable(self):
        self.assertEqual(EvidenceVerifier().verify("sent", SCOPE).status, UNVERIFIABLE)


if __name__ == "__main__":
    unittest.main()
