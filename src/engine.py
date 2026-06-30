"""
engine.py — the Zero Trust Policy Decision Engine.

Takes an access request, runs every policy rule, accumulates a trust score and
policy flags, then maps the result to a decision:

    DENY          - hard_deny flag present, or trust score below the deny line
    MFA_CHALLENGE - require_mfa flag present (and not already satisfied), or a
                    middling score
    ALLOW         - enough trust and no blocking flags

Core Zero Trust principle: "never trust, always verify." Nothing is allowed by
default; trust must be earned per-request, and certain signals (hard_deny) override
everything else.
"""

import sys
sys.path.insert(0, "src")
from policies import ALL_RULES   # noqa: E402

BASELINE_SCORE = 50      # every request starts neutral, not trusted
ALLOW_THRESHOLD = 70     # need to climb above this for a clean allow
DENY_THRESHOLD = 30      # below this, refuse outright


def evaluate(request):
    """Evaluate one access request. Returns a decision dict."""
    score = BASELINE_SCORE
    flags = set()
    reasons = []

    for rule in ALL_RULES:
        delta, rule_flags, reason = rule(request)
        score += delta
        flags |= rule_flags
        if reason:
            reasons.append((delta, reason))

    score = max(0, min(100, score))   # clamp to 0-100

    decision = _decide(score, flags, request)

    return {
        "user": request.get("user", "unknown"),
        "resource": request.get("resource", "unknown"),
        "trust_score": score,
        "decision": decision,
        "flags": sorted(flags),
        "reasons": reasons,
    }


def _decide(score, flags, request):
    """Map score + flags to ALLOW / MFA_CHALLENGE / DENY."""
    # 1. Hard deny overrides everything (compromise indicators).
    if "hard_deny" in flags:
        return "DENY"

    # 2. Too little trust to proceed at all.
    if score < DENY_THRESHOLD:
        return "DENY"

    # 3. A require_mfa flag means step-up — unless MFA was already satisfied.
    if "require_mfa" in flags and not request.get("mfa_passed"):
        return "MFA_CHALLENGE"

    # 4. Enough trust and no blocking flags.
    if score >= ALLOW_THRESHOLD:
        return "ALLOW"

    # 5. Middling trust with no explicit flag — verify to be safe.
    if not request.get("mfa_passed"):
        return "MFA_CHALLENGE"

    return "ALLOW"
