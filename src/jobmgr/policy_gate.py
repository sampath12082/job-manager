"""Code-enforced policy gate. Deny by default; every decision carries a reason.

Order of checks:
  1. forbidden and allowed action lists
  2. side effects: transactional ledger enabled in policy AND a signed, run-bound, fresh ledger
     attestation that reports healthy AND a signed, run-bound, fresh schema attestation that matches the contract
  3. usage counts present (fail closed)
  4. outreach switch and auto-send flags
  5. caps (fail closed when unset)
  6. applications: a trusted consent source is deployed, and the consent is a VerifiedConsent
     issued by the store for this application, scope and date; verified answers; JD coverage;
     priority-3 band; daily cap

Limits: facts are supplied by the caller. The gate can refuse malformed or stale facts, but
it cannot prove the caller ran the real health check. The agent layer must call
TransactionalLedger.health_check() and schema_check.compare() itself on every run.
"""
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Optional

from .consent import VerifiedConsent, _ISSUER
from .contracts import ActionContext
from .attestation import verify as verify_attestation
from .schema_check import SchemaReport, attestation_ok

REQUIRED_USAGE_KEYS = {"invitations", "pending_invitations", "messages", "applications"}


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


def load_policy(path: Path) -> dict:
    policy = json.loads(Path(path).read_text(encoding="utf-8"))
    for key in ("policy_version", "authorization", "ledger", "side_effect_actions", "outreach", "caps",
                "applications", "evidence_kinds", "scoring", "quality_gates",
                "allowed_actions", "forbidden_actions"):
        if key not in policy:
            raise ValueError(f"policy missing key: {key}")
    return policy


def score_band(score: Optional[float], policy: dict) -> Optional[dict]:
    if score is None or not (0 <= score <= 100):
        return None
    for band in policy["scoring"]["interview_score_bands"]:
        if band["min"] <= score <= band["max"]:
            return band
    return None


def quality_outcome(score: Optional[float], critical_failures: list, policy: dict) -> str:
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


def side_effect_error(policy: dict, facts: dict) -> Optional[str]:
    """Side effects need: transactional ledger enabled in policy, and signed ledger and schema
    attestations that verify against the attestation public key, are bound to this run_id and
    policy_version, and are fresh. A signed schema attestation must report a match."""
    if not policy["ledger"]["transactional"]:
        return "no transactional ledger enabled in policy (ledger.transactional is false)"
    key = facts.get("attestation_public_key")
    run_id = facts.get("run_id")
    now = facts.get("now")
    if key is None or not run_id:
        return "no attestation public key or run_id supplied (fail closed)"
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


def consent_error(consent, target_key: str, today: Optional[str], policy: dict) -> Optional[str]:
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


def decide(ctx: ActionContext, policy: dict, usage: dict, facts: Optional[dict] = None) -> Decision:
    """usage: today's counts {"invitations", "pending_invitations", "messages", "applications"}.
    facts: {"ledger_attestation", "schema_check", "now", "today", "consent", "required_answers_verified",
            "jd_coverage_pct", "interview_score"}.
    """
    facts = facts or {}
    version = policy["policy_version"]

    if ctx.action_type in policy["forbidden_actions"]:
        return Decision(False, f"{ctx.action_type} is forbidden by policy {version}")
    if ctx.action_type not in policy["allowed_actions"]:
        return Decision(False, f"{ctx.action_type} is not in the allowed list (fail closed)")

    if ctx.action_type in policy["side_effect_actions"]:
        err = side_effect_error(policy, facts)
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
    if policy["applications"]["applied_requires_portal_confirmation"] and not portal_confirmed:
        return Decision(False, "no portal confirmation; log as pending, not Applied")
    return Decision(True, "portal confirmation present")
