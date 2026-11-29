"""Code-enforced policy gate. Deny by default; every decision carries a reason.

The gate enforces: forbidden and allowed action lists, the outreach switch and
auto-send flags, daily caps and the pending ceiling (fail closed when unset),
usage counts being present, and for applications the owner consent, verified
answers, JD coverage threshold and score band.

The gate does not decide scores or quality outcomes. Those come from the
evaluators; score_band() and quality_outcome() only map numbers to the policy's
declared bands.
"""
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Optional

from .contracts import ActionContext

REQUIRED_USAGE_KEYS = {"invitations", "pending_invitations", "messages", "applications"}


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


def load_policy(path: Path) -> dict:
    policy = json.loads(Path(path).read_text(encoding="utf-8"))
    for key in ("policy_version", "outreach", "caps", "applications", "scoring",
                "quality_gates", "allowed_actions", "forbidden_actions"):
        if key not in policy:
            raise ValueError(f"policy missing key: {key}")
    return policy


def score_band(score: Optional[float], policy: dict) -> Optional[dict]:
    """Return the policy band containing the score, or None if the score is missing or out of range."""
    if score is None or not (0 <= score <= 100):
        return None
    for band in policy["scoring"]["interview_score_bands"]:
        if band["min"] <= score <= band["max"]:
            return band
    return None


def quality_outcome(score: Optional[float], critical_failures: list, policy: dict) -> str:
    """Map a quality score to PASS, PASS_WITH_WARNINGS, RETRY or BLOCKED. Critical failures always block."""
    if critical_failures and policy["quality_gates"]["critical_failures_always_block"]:
        return "BLOCKED"
    if score is None or not (0 <= score <= 100):
        return "BLOCKED"
    gates = policy["quality_gates"]
    if gates["pass"][0] <= score <= gates["pass"][1]:
        return "PASS"
    if gates["pass_with_warnings"][0] <= score <= gates["pass_with_warnings"][1]:
        return "PASS_WITH_WARNINGS"
    if gates["retry"][0] <= score <= gates["retry"][1]:
        return "RETRY"
    return "BLOCKED"


def _cap_check(name: str, cap, used: int) -> Optional[Decision]:
    if cap is None:
        return Decision(False, f"{name} cap not configured (fail closed)")
    if used >= cap:
        return Decision(False, f"{name} cap {cap} reached")
    return None


def decide(ctx: ActionContext, policy: dict, usage: dict, facts: Optional[dict] = None) -> Decision:
    """usage: today's counts {"invitations", "pending_invitations", "messages", "applications"}.
    facts: per-action evidence, e.g. {"owner_consent", "required_answers_verified", "jd_coverage_pct", "interview_score"}.
    """
    facts = facts or {}
    version = policy["policy_version"]

    if ctx.action_type in policy["forbidden_actions"]:
        return Decision(False, f"{ctx.action_type} is forbidden by policy {version}")
    if ctx.action_type not in policy["allowed_actions"]:
        return Decision(False, f"{ctx.action_type} is not in the allowed list (fail closed)")

    if usage is None or not REQUIRED_USAGE_KEYS <= set(usage):
        return Decision(False, "usage counts missing or incomplete; refusing capped action (fail closed)")

    if ctx.action_type in ("send_invitation", "send_message"):
        if policy["outreach"]["switch"] != "ON":
            return Decision(False, "outreach switch is OFF")
        flag = "auto_send_invitations" if ctx.action_type == "send_invitation" else "auto_send_messages"
        if not policy["outreach"][flag]:
            return Decision(False, f"{flag} is false; draft only")

    if ctx.action_type == "send_invitation":
        d = _cap_check("daily invitation", policy["caps"]["daily_invitations"], usage["invitations"])
        if d:
            return d
        ceiling = policy["caps"]["pending_invitation_ceiling"]
        if ceiling is None:
            return Decision(False, "pending invitation ceiling not configured (fail closed)")
        if usage["pending_invitations"] >= ceiling:
            return Decision(False, f"pending invitation ceiling {ceiling} reached")

    if ctx.action_type == "send_message":
        d = _cap_check("daily message", policy["caps"]["daily_messages"], usage["messages"])
        if d:
            return d

    if ctx.action_type == "apply":
        if policy["applications"]["direct_apply_requires_owner_consent"] and facts.get("owner_consent") is not True:
            return Decision(False, "no owner consent recorded for this application")
        if facts.get("required_answers_verified") is not True:
            return Decision(False, "required answers not verified")
        coverage = facts.get("jd_coverage_pct")
        minimum = policy["applications"]["min_jd_must_have_coverage_pct"]
        if coverage is None or coverage < minimum:
            return Decision(False, f"JD must-have coverage {coverage} below {minimum}%")
        band = score_band(facts.get("interview_score"), policy)
        if band is None or not band["direct_apply"]:
            action = band["action"] if band else "no band"
            return Decision(False, f"interview score band '{action}' does not allow direct apply")
        d = _cap_check("daily application", policy["caps"]["daily_applications"], usage["applications"])
        if d:
            return d

    return Decision(True, f"allowed under policy {version}")


def decide_mark_applied(portal_confirmed: bool, policy: dict) -> Decision:
    """Applied status needs portal confirmation. Manual submissions are logged with the manual status and stay pending."""
    if policy["applications"]["applied_requires_portal_confirmation"] and not portal_confirmed:
        return Decision(False, "no portal confirmation; log as pending, not Applied")
    return Decision(True, "portal confirmation present")
