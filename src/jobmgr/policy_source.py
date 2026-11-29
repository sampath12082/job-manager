"""Protected policy source for the gate.

The production gate never accepts a policy from its caller. It calls load_protected_policy(), which:
  1. reads one fixed file: policy/policy.v1.json next to this package (no argument, no override);
  2. requires the file and its directory to be regular, not symlinks, root-owned, and not writable
     by group or others (the same ownership rules as the attestation trust root);
  3. requires the file's SHA-256 to equal POLICY_SHA256, a constant in version-controlled code;
  4. parses the JSON and validates its schema: required keys, no unknown keys, action lists,
     caps not above their ceilings, mandatory safety flags, and the claims hold entries.

Any failure raises PolicyUnavailable, and the gate denies. A policy edit therefore needs a matching
change to POLICY_SHA256 in code. That is deliberate: a policy change is reviewed like code.

Limits (not enforced in this repo):
  - The ownership checks prove nothing if agents run as root or can write the policy directory.
    Deployment must install the tree root-owned and read-only to agent users.
  - Checks run at load time. A file replaced after the check is not detected (TOCTOU).
  - Python cannot stop code that imports or edits this module. That is a deployment control.
"""
import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

POLICY_PATH = Path(__file__).resolve().parents[2] / "policy" / "policy.v1.json"
# SHA-256 of policy/policy.v1.json. Update together with any reviewed policy change.
POLICY_SHA256 = "6413c432a1460ce453eab1e79a42a6d2017dc1184a9bcd24c5a16e1a813f0be0"

REQUIRED_TOP_KEYS = {
    "policy_version", "effective_date", "authorization", "outreach", "ledger", "schema_contract",
    "side_effect_actions", "caps", "applications", "evidence_kinds", "scoring", "quality_gates",
    "recovery", "allowed_actions", "forbidden_actions", "attestation", "claims_hold",
}
REQUIRED_FORBIDDEN = {"withdraw_invitation", "edit_sent_invitation", "resend_sent_invitation",
                      "enter_password", "solve_captcha", "enter_otp"}
REQUIRED_SIDE_EFFECT = {"send_invitation", "send_message", "apply", "upload_resume", "update_portal_profile"}
REQUIRED_HOLDS = {"people_management_years"}
# Ceilings from the Strategy tab and the owner's caps. Raising a cap needs a reviewed policy change.
CAP_CEILINGS = {"daily_invitations": 5, "pending_invitation_ceiling": 40,
                "daily_messages": 5, "daily_applications": 10}
MIN_JD_COVERAGE = 70
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class PolicyUnavailable(RuntimeError):
    """The protected policy cannot be read, verified, or validated. The gate must refuse."""


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise PolicyUnavailable(f"policy invalid: {message}")


def validate_policy(policy: Any) -> None:
    """Raise PolicyUnavailable unless the policy has the required shape and safety floors."""
    _need(isinstance(policy, dict), "top level is not an object")
    missing = REQUIRED_TOP_KEYS - set(policy)
    _need(not missing, f"missing keys {sorted(missing)}")
    unknown = {k for k in policy if k not in REQUIRED_TOP_KEYS and not k.startswith("_")}
    _need(not unknown, f"unexpected keys {sorted(unknown)}")
    _need(isinstance(policy["policy_version"], str) and policy["policy_version"], "policy_version")

    allowed, forbidden, side = policy["allowed_actions"], policy["forbidden_actions"], policy["side_effect_actions"]
    for name, value in (("allowed_actions", allowed), ("forbidden_actions", forbidden), ("side_effect_actions", side)):
        _need(isinstance(value, list) and all(isinstance(x, str) for x in value), f"{name} is not a list of strings")
    _need(REQUIRED_FORBIDDEN <= set(forbidden), "a required forbidden action was removed")
    _need(REQUIRED_SIDE_EFFECT <= set(side), "a required side-effect action was removed")
    _need(set(side) <= set(allowed), "a side-effect action is not in allowed_actions")
    _need(not (set(allowed) & set(forbidden)), "an action is both allowed and forbidden")

    outreach = policy["outreach"]
    _need(isinstance(outreach, dict), "outreach is not an object")
    _need(outreach.get("switch") in {"ON", "OFF", "STOP"}, "outreach.switch is not ON, OFF or STOP")
    _need(isinstance(outreach.get("auto_send_invitations"), bool), "outreach.auto_send_invitations is not a boolean")
    _need(isinstance(outreach.get("auto_send_messages"), bool), "outreach.auto_send_messages is not a boolean")
    _need(outreach.get("invitation_withdrawal") == "forbidden", "invitation withdrawal is not forbidden")
    _need(outreach.get("already_sent_invitations_editable") is False, "sent invitations became editable")

    caps = policy["caps"]
    _need(isinstance(caps, dict), "caps is not an object")
    for name, ceiling in CAP_CEILINGS.items():
        value = caps.get(name)
        _need(value is None or (isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= ceiling),
              f"caps.{name} is above its ceiling {ceiling} or malformed")

    apps = policy["applications"]
    _need(isinstance(apps, dict), "applications is not an object")
    _need(apps.get("direct_apply_requires_owner_consent") is True, "owner consent requirement was removed")
    _need(apps.get("consent_source") in {"none", "verified_store"}, "applications.consent_source is unknown")
    _need(apps.get("applied_requires_portal_confirmation") is True, "portal confirmation requirement was removed")
    coverage = apps.get("min_jd_must_have_coverage_pct")
    _need(isinstance(coverage, int) and not isinstance(coverage, bool) and MIN_JD_COVERAGE <= coverage <= 100,
          f"JD coverage floor below {MIN_JD_COVERAGE}%")
    grantors = apps.get("consent_grantors")
    _need(isinstance(grantors, list) and all(isinstance(g, str) for g in grantors), "consent_grantors malformed")

    ledger = policy["ledger"]
    _need(isinstance(ledger, dict) and isinstance(ledger.get("transactional"), bool), "ledger.transactional is not a boolean")

    quality = policy["quality_gates"]
    _need(isinstance(quality, dict) and quality.get("critical_failures_always_block") is True,
          "critical failures no longer always block")

    bands = policy["scoring"].get("interview_score_bands") if isinstance(policy["scoring"], dict) else None
    _need(isinstance(bands, list) and bands, "scoring.interview_score_bands missing")
    for band in bands:
        _need(isinstance(band, dict) and isinstance(band.get("min"), int) and isinstance(band.get("max"), int)
              and isinstance(band.get("direct_apply"), bool) and isinstance(band.get("action"), str),
              "a scoring band is malformed")
        if band["min"] >= 85:
            _need(band["direct_apply"] is False, f"score band {band['min']}-{band['max']} allows direct apply")

    holds = policy["claims_hold"]
    _need(isinstance(holds, dict), "claims_hold is not an object")
    _need(REQUIRED_HOLDS <= set(holds), "a required claim hold was removed")
    for hold_id in REQUIRED_HOLDS:
        _need(isinstance(holds[hold_id], dict) and isinstance(holds[hold_id].get("status"), str),
              f"claims_hold.{hold_id} is malformed")

    pin = (policy["attestation"] or {}).get("trusted_key_sha256") if isinstance(policy["attestation"], dict) else "x"
    _need(pin is None or (isinstance(pin, str) and _HEX64.match(pin) is not None), "attestation pin is malformed")


def _location_problem(st, label: str) -> str:
    if stat.S_ISLNK(st.st_mode):
        return f"{label} is a symbolic link"
    if os.name != "posix":
        return f"{label}: ownership cannot be verified on this platform"
    if st.st_uid != 0:
        return f"{label} is not owned by root (uid {st.st_uid})"
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return f"{label} is writable by group or others"
    return ""


def _check_location(path: Path) -> None:
    try:
        file_st = os.lstat(path)
        dir_st = os.lstat(path.parent)
    except OSError as exc:
        raise PolicyUnavailable(f"policy file not readable at {path}") from exc
    if stat.S_ISLNK(file_st.st_mode):
        raise PolicyUnavailable("policy file is a symbolic link")
    if not stat.S_ISREG(file_st.st_mode):
        raise PolicyUnavailable("policy path is not a regular file")
    for st, label in ((file_st, "policy file"), (dir_st, "policy directory")):
        problem = _location_problem(st, label)
        if problem:
            raise PolicyUnavailable(f"policy location check failed: {problem}")


def _load(path: Path, pin: str) -> dict:
    """Verify location and pin, then parse and validate. Private: the production gate uses load_protected_policy()."""
    if not isinstance(pin, str) or not _HEX64.match(pin):
        raise PolicyUnavailable("no valid policy pin configured")
    path = Path(path)
    _check_location(path)
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise PolicyUnavailable(f"policy file not readable at {path}") from exc
    if hashlib.sha256(data).hexdigest() != pin:
        raise PolicyUnavailable("policy file does not match the pinned SHA-256")
    try:
        policy = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise PolicyUnavailable("policy file is not valid JSON") from exc
    validate_policy(policy)
    return policy


def load_protected_policy() -> dict:
    """The only policy source for decisions. No arguments: callers cannot choose the file, the pin or the checks."""
    return _load(POLICY_PATH, POLICY_SHA256)
