"""Code-enforced policy gate. Deny by default; every decision carries a reason.

The gate enforces, in order:
  1. forbidden and allowed action lists
  2. transactional ledger: no side-effect action runs unless ledger.transactional is true
  3. usage counts present (fail closed)
  4. outreach switch and auto-send flags
  5. caps and pending ceiling (fail closed when unset)
  6. for applications: a scoped, dated owner consent record, verified answers,
     JD coverage threshold and score band, and the daily application cap

The gate does not decide scores or quality outcomes. score_band() and quality_outcome()
only map numbers to the policy's declared bands.
"""
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Optional

from .contracts import ActionContext

REQUIRED_USAGE_KEYS = {"invitations", "pending_invitations", "messages", "applications"}
CONSENT_KEYS = ("application_id", "granted_by", "granted_at", "expires_at", "scope")


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


def load_policy(path: Path) -> dict:
    policy = json.loads(Path(path).read_text(encoding="utf-8"))
    for key in ("policy_version", "ledger", "side_effect_actions", "outreach", "caps",
                "applications", "evidence_kinds", "scoring", "quality_gates",
                "allowed_actions", "forbidden_actions"):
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


def consent_error(consent: Optional[dict], target_key: str, today: Optional[str], policy: dict) -> Optional[str]:
    """Return why a consent record is not valid for this application, or None if it is valid.

    Dates are ISO YYYY-MM-DD strings. The caller supplies today's date so the check is deterministic.
    """
    apps = policy["applications"]
    if not consent:
        return "no consent record for this application"
    missing = [k for k in CONSENT_KEYS if not consent.get(k)]
    if missing:
        return f"consent record incomplete: {missing}"
    if consent["granted_by"] not in apps["consent_grantors"]:
        return f"consent granted by '{consent['granted_by']}', who is not an approved grantor"
    if consent["scope"] != apps["consent_scope"]:
        return f"consent scope '{consent['scope']}' does not cover '{apps['consent_scope']}'"
    if consent["application_id"] != target_key:
        return "consent covers a different application"
    if not today:
        return "today's date not supplied; cannot check consent expiry (fail closed)"
    if not (consent["granted_at"] <= today <= consent["expires_at"]):
        return f"consent not in effect on {today} (valid {consent['granted_at']} to {consent['expires_at']})"
    return None


SIDE_EFFECT_NOTE = "transactional ledger required before side effects (ledger.transactional is false)"


def decide(ctx: ActionContext, policy: dict, usage: dict, facts: Optional[dict] = None) -> Decision:
    """usage: today's counts {"invitations", "pending_invitations", "messages", "applications"}.
    facts: {"consent": {...}, "today": "YYYY-MM-DD", "required_answers_verified", "jd_coverage_pct", "interview_score"}.
    """
    facts = facts or {}
    version = policy["policy_version"]

    if ctx.action_type in policy["forbidden_actions"]:
        return Decision(False, f"{ctx.action_type} is forbidden by policy {version}")
    if ctx.action_type not in policy["allowed_actions"]:
        return Decision(False, f"{ctx.action_type} is not in the allowed list (fail closed)")

    if ctx.action_type in policy["side_effect_actions"] and not policy["ledger"]["transactional"]:
        return Decision(False, SIDE_EFFECT_NOTE)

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
        if policy["applications"]["direct_apply_requires_owner_consent"]:
            err = consent_error(facts.get("consent"), ctx.target_key, facts.get("today"), policy)
            if err:
                return Decision(False, err)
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
