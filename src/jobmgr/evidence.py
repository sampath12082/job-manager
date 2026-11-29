"""Evidence verification, scoped to one action.

A reference only counts if a resolver confirms it FOR THE EXACT ACTION. The verifier passes the
expected ActionScope (action type, target, account) to the resolver. A resolver must return the
scope it actually checked. The verifier rejects any result whose scope differs from the expected
one, so a screenshot or record about another target cannot prove this action.

Absence (NOT_FOUND) is accepted only from an AUTHORITATIVE kind: a source that can query the
external system for this action (for example the portal's own application list, or the Gmail
Sent folder searched by recipient and job). A screenshot or a free-text note is never authoritative
for absence.

Resolvers are supplied by the agent layer. No resolver is wired in this repo. Without one,
every reference is UNVERIFIABLE and the ledger records OUTCOME_UNKNOWN.

Limit: the verifier trusts what a resolver returns. A resolver that lies about its scope or its
result can still mislead the verifier. Resolvers must run in the agent layer against the real
system and be reviewed as part of that layer.
"""
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, Optional

VERIFIED = "verified"
NOT_FOUND = "not_found"
UNVERIFIABLE = "unverifiable"


@dataclass(frozen=True)
class ActionScope:
    action_type: str
    target: str
    account: str

    def __post_init__(self):
        for name in ("action_type", "target", "account"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"ActionScope.{name} must be a non-empty string")


@dataclass(frozen=True)
class EvidenceResult:
    status: str
    detail: str
    scope: Optional[ActionScope] = None  # the scope the resolver actually checked


Resolver = Callable[[str, ActionScope], EvidenceResult]


def parse(evidence: str):
    if not evidence or ":" not in evidence:
        return None, None
    kind, ref = evidence.split(":", 1)
    return kind, ref.strip()


class EvidenceVerifier:
    def __init__(self, resolvers: Optional[Dict[str, Resolver]] = None,
                 authoritative: Iterable[str] = ()):
        self._resolvers = dict(resolvers or {})
        self._authoritative = frozenset(authoritative)

    @property
    def wired_kinds(self):
        return sorted(self._resolvers)

    def is_authoritative(self, kind: str) -> bool:
        return kind in self._authoritative and kind in self._resolvers

    def verify(self, evidence: str, scope: ActionScope) -> EvidenceResult:
        if not isinstance(scope, ActionScope):
            return EvidenceResult(UNVERIFIABLE, "no action scope supplied; cannot verify action-specific evidence")
        kind, ref = parse(evidence)
        if kind is None or not ref:
            return EvidenceResult(UNVERIFIABLE, "reference is not kind:reference")
        resolver = self._resolvers.get(kind)
        if resolver is None:
            return EvidenceResult(UNVERIFIABLE, f"no resolver wired for kind '{kind}'")
        try:
            result = resolver(ref, scope)
        except Exception as exc:  # any failure to look up is unverifiable, never verified
            return EvidenceResult(UNVERIFIABLE, f"resolver error: {type(exc).__name__}")
        if not isinstance(result, EvidenceResult) or result.status not in (VERIFIED, NOT_FOUND, UNVERIFIABLE):
            return EvidenceResult(UNVERIFIABLE, "resolver returned an unknown result")
        if result.status == UNVERIFIABLE:
            return result
        if result.scope != scope:
            return EvidenceResult(UNVERIFIABLE,
                                  "resolver checked a different action scope than the one being verified")
        if result.status == NOT_FOUND and not self.is_authoritative(kind):
            return EvidenceResult(UNVERIFIABLE, f"kind '{kind}' is not authoritative for absence")
        return result
