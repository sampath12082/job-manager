"""Code-enforced policy gate. Deny by default; every decision carries a reason."""
from dataclasses import dataclass
import json
from pathlib import Path

from .contracts import ActionContext


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


def load_policy(path: Path) -> dict:
    policy = json.loads(Path(path).read_text(encoding="utf-8"))
    for key in ("policy_version", "outreach", "caps", "allowed_actions", "forbidden_actions"):
        if key not in policy:
            raise ValueError(f"policy missing key: {key}")
    return policy


def decide(ctx: ActionContext, policy: dict, usage: dict) -> Decision:
    """usage holds today's counts: {"invitations": n, "messages": n, "applications": n, "pending_invitations": n}."""
    if ctx.action_type in policy["forbidden_actions"]:
        return Decision(False, f"{ctx.action_type} is forbidden by policy {policy['policy_version']}")
    if ctx.action_type not in policy["allowed_actions"]:
        return Decision(False, f"{ctx.action_type} is not in the allowed list (fail closed)")

    if ctx.action_type in ("send_invitation", "send_message", "apply"):
        if policy["outreach"]["switch"] != "ON" and ctx.action_type != "apply":
            return Decision(False, "outreach switch is OFF")

    if ctx.action_type == "send_invitation":
        cap = policy["caps"]["daily_invitations"]
        ceiling = policy["caps"]["pending_invitation_ceiling"]
        if cap is None or ceiling is None:
            return Decision(False, "invitation cap or pending ceiling not configured (fail closed)")
        if usage.get("invitations", 0) >= cap:
            return Decision(False, f"daily invitation cap {cap} reached")
        if usage.get("pending_invitations", 0) >= ceiling:
            return Decision(False, f"pending invitation ceiling {ceiling} reached")

    if ctx.action_type == "send_message":
        cap = policy["caps"]["daily_messages"]
        if cap is None:
            return Decision(False, "message cap not configured (fail closed)")
        if usage.get("messages", 0) >= cap:
            return Decision(False, f"daily message cap {cap} reached")

    if ctx.action_type == "apply":
        cap = policy["caps"]["daily_applications"]
        if cap is None:
            return Decision(False, "application cap not configured (fail closed)")
        if usage.get("applications", 0) >= cap:
            return Decision(False, f"daily application cap {cap} reached")

    return Decision(True, f"allowed under policy {policy['policy_version']}")


def decide_mark_applied(portal_confirmed: bool, policy: dict) -> Decision:
    """Applied status needs portal confirmation. Manual submissions are logged as Mannually-Applied."""
    if policy["applications"]["applied_requires_portal_confirmation"] and not portal_confirmed:
        return Decision(False, "no portal confirmation; log as pending, not Applied")
    return Decision(True, "portal confirmation present")
