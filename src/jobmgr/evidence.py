"""Evidence verification. A reference only counts if a resolver confirms it.

Each evidence kind needs a resolver that looks the reference up in the real system
(Gmail thread, Naukri application history, portal confirmation page, Sent list, screenshot store).
Resolvers are supplied by the agent layer, because only that layer has the tools to look.

No resolver is wired in this repo. Without one, every reference is UNVERIFIABLE, and the
ledger records the outcome as OUTCOME_UNKNOWN, never as completed.
"""
from dataclasses import dataclass
from typing import Callable, Dict, Optional

VERIFIED = "verified"
NOT_FOUND = "not_found"
UNVERIFIABLE = "unverifiable"


@dataclass(frozen=True)
class EvidenceResult:
    status: str
    detail: str


Resolver = Callable[[str], EvidenceResult]


def parse(evidence: str):
    if not evidence or ":" not in evidence:
        return None, None
    kind, ref = evidence.split(":", 1)
    return kind, ref.strip()


class EvidenceVerifier:
    def __init__(self, resolvers: Optional[Dict[str, Resolver]] = None):
        self._resolvers = dict(resolvers or {})

    @property
    def wired_kinds(self):
        return sorted(self._resolvers)

    def verify(self, evidence: str) -> EvidenceResult:
        kind, ref = parse(evidence)
        if kind is None or not ref:
            return EvidenceResult(UNVERIFIABLE, "reference is not kind:reference")
        resolver = self._resolvers.get(kind)
        if resolver is None:
            return EvidenceResult(UNVERIFIABLE, f"no resolver wired for kind '{kind}'")
        try:
            result = resolver(ref)
        except Exception as exc:  # any failure to look up is unverifiable, never verified
            return EvidenceResult(UNVERIFIABLE, f"resolver error: {type(exc).__name__}")
        if result.status not in (VERIFIED, NOT_FOUND, UNVERIFIABLE):
            return EvidenceResult(UNVERIFIABLE, f"resolver returned unknown status {result.status!r}")
        return result
