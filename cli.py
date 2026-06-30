#!/usr/bin/env python3
"""
cli.py — Zero Trust Policy Decision Engine.

Usage:
    python cli.py                 # run the built-in demo scenarios
    python cli.py requests.json   # evaluate requests from a JSON file
                                  # (a list of request objects)

Each request is evaluated independently — "never trust, always verify."
"""

import sys
import json

sys.path.insert(0, "src")
from engine import evaluate   # noqa: E402

RED = "\033[91m"; GREEN = "\033[92m"; YELLOW = "\033[93m"
BLUE = "\033[94m"; BOLD = "\033[1m"; RESET = "\033[0m"

DECISION_COLOR = {"ALLOW": GREEN, "MFA_CHALLENGE": YELLOW, "DENY": RED}

BANNER = f"""{BOLD}{BLUE}
==================================================
   Zero Trust Policy Decision Engine
   never trust, always verify
=================================================={RESET}"""


DEMO_REQUESTS = [
    {"label": "Known device, MFA passed, office hours",
     "user": "tareq", "authenticated": True, "mfa_passed": True,
     "device_id": "laptop-tareq-01", "device_healthy": True,
     "country": "BD", "hour": 14, "resource": "email"},
    {"label": "Unrecognized device",
     "user": "tareq", "authenticated": True, "mfa_passed": False,
     "device_id": "cafe-pc-77", "country": "BD", "hour": 14, "resource": "email"},
    {"label": "Accessing sensitive payroll-db (no MFA yet)",
     "user": "tareq", "authenticated": True, "mfa_passed": False,
     "device_id": "laptop-tareq-01", "country": "BD", "hour": 14,
     "resource": "payroll-db"},
    {"label": "Impossible travel (account compromise)",
     "user": "tareq", "authenticated": True, "mfa_passed": True,
     "device_id": "laptop-tareq-01", "country": "BD", "hour": 14,
     "impossible_travel": True, "resource": "email"},
    {"label": "Request from high-risk country",
     "user": "tareq", "authenticated": True, "mfa_passed": True,
     "device_id": "laptop-tareq-01", "country": "KP", "hour": 3,
     "resource": "admin-console"},
    {"label": "Unauthenticated request",
     "user": "unknown", "authenticated": False, "resource": "email"},
]


def show(result):
    color = DECISION_COLOR.get(result["decision"], "")
    label = result.pop("label", None)
    if label:
        print(f"{BOLD}Scenario:{RESET} {label}")
    print(f"  User        : {result['user']}")
    print(f"  Resource    : {result['resource']}")
    print(f"  Trust score : {result['trust_score']}/100")
    print(f"  Decision    : {color}{BOLD}{result['decision']}{RESET}")
    if result["flags"]:
        print(f"  Flags       : {', '.join(result['flags'])}")
    print(f"  {BOLD}Why:{RESET}")
    for delta, reason in result["reasons"]:
        sign = f"{delta:+d}" if delta else "  "
        print(f"     [{sign}] {reason}")
    print()


def main():
    print(BANNER)
    print()

    if len(sys.argv) > 1:
        with open(sys.argv[1]) as f:
            requests = json.load(f)
        for req in requests:
            result = evaluate(req)
            result["label"] = req.get("label")
            show(result)
        return

    for req in DEMO_REQUESTS:
        result = evaluate(req)
        result["label"] = req.get("label")
        show(result)


if __name__ == "__main__":
    main()
