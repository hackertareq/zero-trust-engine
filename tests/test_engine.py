"""
test_engine.py — tests for the Zero Trust decision engine.

Each test builds a request and asserts the expected decision, covering the
ALLOW / MFA_CHALLENGE / DENY paths and the key override rules.

Run with:  python tests/test_engine.py
"""

import sys
sys.path.insert(0, "src")
from engine import evaluate


def base_good_request(**overrides):
    """A trustworthy baseline request; override fields per test."""
    req = {
        "user": "tareq", "authenticated": True, "mfa_passed": True,
        "device_id": "laptop-tareq-01", "device_healthy": True,
        "country": "BD", "hour": 12, "resource": "email",
    }
    req.update(overrides)
    return req


def test_ideal_request_allowed():
    assert evaluate(base_good_request())["decision"] == "ALLOW"


def test_unauthenticated_denied():
    r = evaluate({"user": "x", "authenticated": False, "resource": "email"})
    assert r["decision"] == "DENY"


def test_unknown_device_triggers_mfa():
    r = evaluate(base_good_request(device_id="random-pc", mfa_passed=False))
    assert r["decision"] == "MFA_CHALLENGE"


def test_impossible_travel_denied_even_with_mfa():
    # Hard override: good signals must NOT rescue a compromise indicator.
    r = evaluate(base_good_request(impossible_travel=True))
    assert r["decision"] == "DENY"


def test_high_risk_country_denied():
    r = evaluate(base_good_request(country="KP"))
    assert r["decision"] == "DENY"


def test_sensitive_resource_forces_mfa():
    # Even a perfect-score request must step up for sensitive resources.
    r = evaluate(base_good_request(mfa_passed=False, resource="payroll-db"))
    assert r["decision"] == "MFA_CHALLENGE"


def test_sensitive_resource_allowed_after_mfa():
    r = evaluate(base_good_request(mfa_passed=True, resource="payroll-db"))
    assert r["decision"] == "ALLOW"


def test_score_is_clamped():
    r = evaluate(base_good_request())
    assert 0 <= r["trust_score"] <= 100


def test_off_hours_lowers_trust():
    day = evaluate(base_good_request(mfa_passed=False, hour=12))["trust_score"]
    night = evaluate(base_good_request(mfa_passed=False, hour=3))["trust_score"]
    assert night < day


def run_all():
    tests = [v for k, v in globals().items() if k.startswith("test_")]
    passed = 0
    for t in tests:
        try:
            t()
            print(f"  PASS  {t.__name__}")
            passed += 1
        except AssertionError as e:
            print(f"  FAIL  {t.__name__}: {e}")
        except Exception as e:
            print(f"  ERROR {t.__name__}: {e}")
    print(f"\n{passed}/{len(tests)} tests passed.")


if __name__ == "__main__":
    run_all()
