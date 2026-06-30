"""
policies.py — the Zero Trust policy rules.

Each rule examines an access request and returns a verdict:
    (score_delta, flags, reason)

score_delta : how much this signal adds to or subtracts from trust
flags       : set of policy flags, e.g. "require_mfa", "hard_deny"
reason      : human-readable explanation for the audit log

This mirrors how real Zero Trust engines (Okta, Azure AD Conditional Access,
Google BeyondCorp) combine many signals into one access decision.
"""

# Known/managed devices the organization issued. (A real system queries an MDM.)
KNOWN_DEVICES = {"laptop-tareq-01", "phone-tareq-01", "workstation-hq-14"}

# Locations the organization normally operates from.
TRUSTED_COUNTRIES = {"BD", "IN"}            # e.g. Bangladesh, India offices
HIGH_RISK_COUNTRIES = {"KP", "RU-unknown"}  # example high-risk origins

SENSITIVE_RESOURCES = {"payroll-db", "admin-console", "source-code-repo"}


def rule_identity(req):
    """Is the user authenticated, and how strongly?"""
    if not req.get("authenticated"):
        return (-100, {"hard_deny"}, "User is not authenticated.")
    if req.get("mfa_passed"):
        return (30, set(), "Strong identity: MFA already satisfied.")
    return (10, set(), "Identity authenticated (single factor).")


def rule_device(req):
    """Is the device known and healthy?"""
    device = req.get("device_id", "")
    if device not in KNOWN_DEVICES:
        return (-25, {"require_mfa"}, f"Unrecognized device '{device}'.")
    if not req.get("device_healthy", True):
        return (-30, {"require_mfa"}, "Known device but failed health check "
                                      "(e.g. outdated OS / no disk encryption).")
    return (25, set(), f"Recognized, healthy device '{device}'.")


def rule_location(req):
    """Where is the request coming from?"""
    country = req.get("country", "")
    if country in HIGH_RISK_COUNTRIES:
        return (-50, {"hard_deny"}, f"Request from high-risk location '{country}'.")
    if country in TRUSTED_COUNTRIES:
        return (20, set(), f"Request from trusted location '{country}'.")
    return (-15, {"require_mfa"}, f"Request from unusual location '{country}'.")


def rule_impossible_travel(req):
    """Two logins too far apart in time vs. distance = account compromise."""
    if req.get("impossible_travel"):
        return (-100, {"hard_deny"},
                "Impossible travel detected (two distant logins too close in time).")
    return (0, set(), "")


def rule_behavior(req):
    """Does the request match the user's normal pattern?"""
    deltas, flags, reasons = 0, set(), []

    hour = req.get("hour", 12)
    if hour < 5 or hour >= 23:
        deltas -= 15
        flags.add("require_mfa")
        reasons.append(f"Off-hours access at {hour:02d}:00.")

    if req.get("failed_attempts", 0) >= 3:
        deltas -= 20
        flags.add("require_mfa")
        reasons.append(f"{req['failed_attempts']} recent failed attempts.")

    reason = " ".join(reasons) if reasons else "Behavior within normal pattern."
    return (deltas, flags, reason)


def rule_resource_sensitivity(req):
    """Sensitive resources demand more trust (require MFA even if score is okay)."""
    resource = req.get("resource", "")
    if resource in SENSITIVE_RESOURCES:
        return (0, {"require_mfa"},
                f"'{resource}' is a sensitive resource (step-up verification).")
    return (0, set(), "")


ALL_RULES = [
    rule_identity,
    rule_device,
    rule_location,
    rule_impossible_travel,
    rule_behavior,
    rule_resource_sensitivity,
]
