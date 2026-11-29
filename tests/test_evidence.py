import unittest

from jobmgr.evidence import NOT_FOUND, UNVERIFIABLE, VERIFIED, EvidenceResult, EvidenceVerifier, parse


class EvidenceTests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(parse("gmail_thread:19c3a0"), ("gmail_thread", "19c3a0"))
        self.assertEqual(parse("sent"), (None, None))
        self.assertEqual(parse("gmail_thread:"), ("gmail_thread", ""))

    def test_no_resolvers_means_unverifiable(self):
        r = EvidenceVerifier().verify("portal_confirmation:998877")
        self.assertEqual(r.status, UNVERIFIABLE)
        self.assertIn("no resolver", r.detail)

    def test_resolver_confirms_reference(self):
        v = EvidenceVerifier({"gmail_thread": lambda ref: EvidenceResult(VERIFIED, f"thread {ref} exists")})
        self.assertEqual(v.verify("gmail_thread:abc").status, VERIFIED)

    def test_resolver_not_finding_reference_is_not_verified(self):
        v = EvidenceVerifier({"gmail_thread": lambda ref: EvidenceResult(NOT_FOUND, "no such thread")})
        self.assertEqual(v.verify("gmail_thread:abc").status, NOT_FOUND)

    def test_resolver_error_is_unverifiable_never_verified(self):
        def boom(ref):
            raise TimeoutError("gmail timed out")
        v = EvidenceVerifier({"gmail_thread": boom})
        r = v.verify("gmail_thread:abc")
        self.assertEqual(r.status, UNVERIFIABLE)
        self.assertIn("TimeoutError", r.detail)

    def test_unknown_status_from_resolver_is_unverifiable(self):
        v = EvidenceVerifier({"screenshot": lambda ref: EvidenceResult("probably", "?")})
        self.assertEqual(v.verify("screenshot:x").status, UNVERIFIABLE)

    def test_malformed_reference_unverifiable(self):
        self.assertEqual(EvidenceVerifier().verify("sent").status, UNVERIFIABLE)


if __name__ == "__main__":
    unittest.main()
