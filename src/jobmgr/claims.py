"""Held-claim enforcement for text an agent is about to emit through a side-effect action.

Policy `claims_hold` lists claims that must not be emitted. The gate calls check_output() on the
exact text the agent intends to send, submit or upload (facts["claim_text"]). Any violation denies
the action.

Release. A hold is released only by a release record signed with the trusted attestation key
(component "claim_release"). The record must name the claim, the approved value, the policy
version, a corrected source document, and an Approved Claims tab row. A status field edited in
the policy file does not release a hold.

Limits:
  - Detection is pattern-based. It catches the held figure ("8.8", or "8"/"eight" years in a
    management sentence). It does not catch every paraphrase, and it does not check dates.
  - The caller supplies the text. The gate checks that text, not the text the agent finally sends.
    Only the agent's emit path can close that gap, and no such path exists in this repo.
"""
import re
from typing import Dict, List, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .attestation import verify_payload

RELEASE_COMPONENT = "claim_release"

_SENTENCE_SPLIT = re.compile(r"[.!?;\n]+")
_YEARS_FIGURE = re.compile(r"\b(8\.8|8|eight)\s*(\+\s*)?(-\s*)?(years?|yrs?)\b", re.IGNORECASE)
_MANAGEMENT_CONTEXT = re.compile(r"manag|lead|people|headcount|direct reports?|team", re.IGNORECASE)
_BARE_EIGHT_POINT_EIGHT = re.compile(r"\b8\.8\b")

# Enforcement rules per held claim id. A held claim without a rule here fails closed.
_RULES = {
    "people_management_years": "people_management",
}


class ClaimConfigError(RuntimeError):
    """A held claim cannot be enforced (no rule). The gate must refuse."""


def _people_management_violations(text: str) -> List[str]:
    out = []
    if _BARE_EIGHT_POINT_EIGHT.search(text):
        out.append("people_management_years: held figure 8.8 appears")
    for sentence in _SENTENCE_SPLIT.split(text):
        if _YEARS_FIGURE.search(sentence) and _MANAGEMENT_CONTEXT.search(sentence):
            out.append("people_management_years: held years figure in a management context")
            break
    return out


_CHECKERS = {"people_management": _people_management_violations}


def release_is_verified(hold_id: str, hold: dict, policy_version: str,
                        release_key: Optional[Ed25519PublicKey]) -> bool:
    if release_key is None:
        return False
    rec = hold.get("release")
    if not isinstance(rec, dict) or not isinstance(rec.get("payload"), dict):
        return False
    payload = rec["payload"]
    if not verify_payload(release_key, payload, rec.get("signature")):
        return False
    return (payload.get("component") == RELEASE_COMPONENT
            and payload.get("claim") == hold_id
            and payload.get("policy_version") == policy_version
            and payload.get("source_doc_corrected") is True
            and payload.get("claims_tab_row_status") == "Approved"
            and bool(payload.get("approved_value"))
            and bool(payload.get("approved_by"))
            and bool(payload.get("approved_on")))


def active_holds(policy: dict, release_key: Optional[Ed25519PublicKey]) -> Dict[str, dict]:
    """Holds that are still enforced. A hold stays active unless a signed release record verifies."""
    active = {}
    for hold_id, hold in (policy.get("claims_hold") or {}).items():
        if release_is_verified(hold_id, hold, policy["policy_version"], release_key):
            continue
        active[hold_id] = hold
    return active


def check_output(text, policy: dict, release_key: Optional[Ed25519PublicKey]) -> List[str]:
    """Return violations for text an agent intends to emit. An empty list means no active hold is breached."""
    if not isinstance(text, str):
        return ["claim text is missing or not a string (fail closed)"]
    violations = []
    for hold_id in active_holds(policy, release_key):
        rule = _RULES.get(hold_id)
        if rule is None:
            raise ClaimConfigError(f"held claim '{hold_id}' has no enforcement rule (fail closed)")
        violations.extend(_CHECKERS[rule](text))
    return violations
