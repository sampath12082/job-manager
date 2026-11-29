"""Code-enforced policy gate. Deny by default; every decision carries a reason.

Public entry points: decide(ctx, usage, facts), decide_mark_applied(portal_confirmed), score_band(score)
and quality_outcome(score, critical_failures). None takes a policy, a path, a key, a pin or an ownership
setting. The policy comes from policy_source.load_protected_policy() (fixed file, pinned SHA-256,
schema validated). The verifying key comes from the shipped trust root, which is built from that policy.
Facts cannot supply a policy, key, path, pin or ownership setting. If the protected policy is unavailable,
every decision is refused.

Order of checks:
  1. forbidden and allowed action lists
  2. side effects:
       a. transactional ledger enabled in policy
       b. signed, run-bound, fresh ledger attestation that reports healthy
       c. signed, run-bound, fresh schema attestation that matches the contract
       d. claim_text (the exact text to emit) breaches no active held claim (claims.py)
     Any exception in a-d denies the action.
  3. usage counts present (fail closed)
  4. outreach switch and auto-send flags
  5. caps (fail closed when unset)
  6. applications: a trusted consent source is deployed, and the consent is a VerifiedConsent
     issued by the store for this application, scope and date; verified answers; JD coverage;
     priority-3 band; daily cap

Limits: facts are supplied by the caller. The gate can refuse malformed or stale facts, but
it cannot prove the caller ran the real health check, nor that the caller emits the text it checked.
The agent layer must call TransactionalLedger.health_check() and schema_check.compare() itself on
every run, and must emit only the checked text.
"""
from dataclasses import dataclass
from typing import Optional

from . import claims
from .consent import VerifiedConsent, _ISSUER
from .policy_source import PolicyUnavailable, load_protected_policy
from .contracts import ActionContext
from .attestation import TrustConfig, TrustedKeyUnavailable, load_trusted_public_key, shipped_trust, verify as verify_attestation
from .schema_check import SchemaReport, attestation_ok

REQUIRED_USAGE_KEYS = {"invitations", "pending_invitations", "messages", "applications"}


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


def score_band(score: Optional[float]) -> Optional[dict]:
    """Band for an interview score from the protected policy. None when the policy is unavailable."""
    try:
        policy = load_protected_policy()
    except PolicyUnavailable:
        return None
    return _score_band(score, policy)


def _score_band(score: Optional[float], policy: dict) -> Optional[dict]:
    if score is None or not (0 <= score <= 100):
        return None
    for band in policy["scoring"]["interview_score_bands"]:
        if band["min"] <= score <= band["max"]:
            return band
    return None


def quality_outcome(score: Optional[float], critical_failures: list) -> str:
    """Quality outcome from the protected policy. BLOCKED when the policy is unavailable."""
    try:
        policy = load_protected_policy()
    except PolicyUnavailable:
        return "BLOCKED"
    return _quality_outcome(score, critical_failures, policy)


def _quality_outcome(score: Optional[float], critical_failures: list, policy: dict) -> str:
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


def _cap_check(name: str, cap, used: int) -> Optional["Decision"]:
    if cap is None:
        return Decision(False, f"{name} cap not configured (fail closed)")
    if used >= cap:
        return Decision(False, f"{name} cap {cap} reached")
    return None


def _side_effect_error(policy: dict, facts: dict, trust: TrustConfig) -> Optional[str]:
    """Ledger switch, then signed ledger and schema attestations verified against the trusted key."""
    if not policy["ledger"]["transactional"]:
        return "no transactional ledger enabled in policy (ledger.transactional is false)"
    try:
        key = load_trusted_public_key(trust)
    except TrustedKeyUnavailable as exc:
        return f"{exc} (fail closed)"
    run_id = facts.get("run_id")
    now = facts.get("now")
    if not run_id:
        return "no run_id supplied (fail closed)"
    version = policy["policy_version"]
    ok, reason, body = verify_attestation(key, facts.get("ledger_attestation"), "ledger",
                                          run_id, version, now)
    if not ok:
        return "ledger attestation: " + reason
    if body.get("healthy") is not True:
        return "ledger attestation reports unhealthy (not a healthy live transactional connection)"
    ok, reason, sbody = verify_attestation(key, facts.get("schema_attestation"), "schema",
                                           run_id, version, now)
    if not ok:
        return "schema attestation: " + reason
    report = SchemaReport(sbody.get("status"), list(sbody.get("diagnostics") or []),
                          sbody.get("captured_at"), sbody.get("source"))
    err = attestation_ok(report, now)
    if err:
        return err
    return None


def _claim_error(policy: dict, facts: dict, trust: TrustConfig) -> Optional[str]:
    """The exact text to emit must breach no active held claim. A hold is released only by a verified release record."""
    if "claim_text" not in facts:
        return "no claim_text supplied; held claims cannot be checked (fail closed)"
    try:
        release_key = load_trusted_public_key(trust)
    except TrustedKeyUnavailable:
        release_key = None  # no trusted key: every hold stays active
    violations = claims.check_output(facts["claim_text"], policy, release_key)
    if violations:
        return "held claim in output: " + "; ".join(violations)
    return None


def _consent_error(consent, target_key: str, today: Optional[str], policy: dict) -> Optional[str]:
    """Return why consent does not allow this application, or None if it does."""
    apps = policy["applications"]
    if apps["consent_source"] != "verified_store":
        return "no trusted consent source deployed (applications.consent_source is 'none')"
    if consent is None:
        return "no consent record for this application"
    if not isinstance(consent, VerifiedConsent) or consent._issued_by is not _ISSUER:
        return "consent is not a VerifiedConsent issued by the consent store (dicts are refused)"
    if consent.grantor not in apps["consent_grantors"]:
        return f"consent granted by '{consent.grantor}', who is not an approved grantor"
    if consent.scope != apps["consent_scope"]:
        return f"consent scope '{consent.scope}' does not cover '{apps['consent_scope']}'"
    if consent.application_id != target_key:
        return "consent covers a different application"
    if not today:
        return "today's date not supplied; cannot check consent expiry (fail closed)"
    if not (consent.granted_at <= today <= consent.expires_at):
        return f"consent not in effect on {today} (valid {consent.granted_at} to {consent.expires_at})"
    return None


def decide(ctx: ActionContext, usage: dict, facts: Optional[dict] = None) -> Decision:
    """Production gate. Policy comes from the protected source; trust is built from that policy.

    usage: today's counts {"invitations", "pending_invitations", "messages", "applications"}.
    facts: {"run_id", "now", "ledger_attestation", "schema_attestation", "claim_text", "today",
            "consent", "required_answers_verified", "jd_coverage_pct", "interview_score"}.
    Any key in facts that names a policy, path, key, pin or ownership setting is ignored.
    """
    try:
        policy = load_protected_policy()
    except PolicyUnavailable as exc:
        return Decision(False, f"protected policy unavailable: {exc} (fail closed)")
    return _decide(ctx, policy, usage, facts, shipped_trust(policy))


def _decide(ctx: ActionContext, policy: dict, usage: dict, facts: Optional[dict], trust: TrustConfig) -> Decision:
    """Private. Only decide() calls this in production. The test module passes a TrustConfig for its own key."""
    facts = facts or {}
    version = policy["policy_version"]

    if ctx.action_type in policy["forbidden_actions"]:
        return Decision(False, f"{ctx.action_type} is forbidden by policy {version}")
    if ctx.action_type not in policy["allowed_actions"]:
        return Decision(False, f"{ctx.action_type} is not in the allowed list (fail closed)")

    if ctx.action_type in policy["side_effect_actions"]:
        try:
            err = _side_effect_error(policy, facts, trust) or _claim_error(policy, facts, trust)
        except Exception as exc:  # any failure in trust, parsing or verification denies
            return Decision(False, f"side-effect verification failed ({type(exc).__name__}) (fail closed)")
        if err:
            return Decision(False, err)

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
            err = _consent_error(facts.get("consent"), ctx.target_key, facts.get("today"), policy)
            if err:
                return Decision(False, err)
        if facts.get("required_answers_verified") is not True:
            return Decision(False, "required answers not verified")
        coverage = facts.get("jd_coverage_pct")
        minimum = policy["applications"]["min_jd_must_have_coverage_pct"]
        if coverage is None or coverage < minimum:
            return Decision(False, f"JD must-have coverage {coverage} below {minimum}%")
        band = _score_band(facts.get("interview_score"), policy)
        if band is None or not band["direct_apply"]:
            action = band["action"] if band else "no band"
            return Decision(False, f"interview score band '{action}' does not allow direct apply")
        d = _cap_check("daily application", policy["caps"]["daily_applications"], usage["applications"])
        if d:
            return d

    return Decision(True, f"allowed under policy {version}")


def decide_mark_applied(portal_confirmed: bool) -> Decision:
    try:
        policy = load_protected_policy()
    except PolicyUnavailable as exc:
        return Decision(False, f"protected policy unavailable: {exc} (fail closed)")
    return _decide_mark_applied(portal_confirmed, policy)


def _decide_mark_applied(portal_confirmed: bool, policy: dict) -> Decision:
    if policy["applications"]["applied_requires_portal_confirmation"] and not portal_confirmed:
        return Decision(False, "no portal confirmation; log as pending, not Applied")
    return Decision(True, "portal confirmation present")
