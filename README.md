# Zero Trust Policy Decision Engine

A Zero Trust access-control engine that evaluates every request independently on
**identity, device, location, and behavior**, then returns a decision —
**ALLOW**, **MFA CHALLENGE**, or **DENY** — with a full explanation of the
signals behind it. Models how modern enterprise security (Okta, Azure AD
Conditional Access, Google BeyondCorp) actually makes access decisions.

Built in pure Python (no external dependencies).

```
Scenario: Accessing sensitive payroll-db (no MFA yet)
  Trust score : 100/100
  Decision    : MFA_CHALLENGE
  Why:
     [+10] Identity authenticated (single factor).
     [+25] Recognized, healthy device 'laptop-tareq-01'.
     [+20] Request from trusted location 'BD'.
     [  ] 'payroll-db' is a sensitive resource (step-up verification).
```

## The principle: never trust, always verify

The old "castle and moat" model trusted anything inside the network perimeter.
Zero Trust discards that: **no request is trusted by default**, regardless of
origin. Every request must earn trust, every time, based on live signals — and
some signals (compromise indicators) override everything else.

## How the engine decides

Each request starts at a neutral baseline score (50/100). Policy rules adjust
the score and may attach flags:

| Signal | Rule |
|---|---|
| **Identity** | Authenticated? MFA satisfied? Unauthenticated = hard deny. |
| **Device** | Known/managed and healthy? Unknown device → step-up MFA. |
| **Location** | Trusted country boosts trust; high-risk country = hard deny. |
| **Impossible travel** | Two distant logins too close in time = compromise = hard deny. |
| **Behavior** | Off-hours access and repeated failures lower trust. |
| **Resource sensitivity** | Sensitive resources require MFA even at a high score. |

The final state maps to a decision:

- **DENY** — a `hard_deny` flag (compromise/high-risk) or score below the deny line
- **MFA CHALLENGE** — a `require_mfa` flag (and MFA not yet satisfied), or middling trust
- **ALLOW** — sufficient trust and no blocking flags

Two design choices reflect real Zero Trust thinking:
1. **Hard overrides win.** Impossible travel is denied *even if* MFA passed and
   the device is known — good signals can't rescue a compromise indicator.
2. **Trust is contextual to the resource.** A perfect-score request still has to
   step up for sensitive data — *who* you are isn't enough; *what* you're
   reaching for matters too.

## Usage

```bash
python cli.py                          # run the built-in demo scenarios
python cli.py data/sample_requests.json   # evaluate your own requests
```

Each request is a JSON object with signal fields — see
`data/sample_requests.json` for the format. Edit it to model your own scenarios.

## Run the tests

```bash
python tests/test_engine.py
```

Tests cover every decision path plus the key overrides (impossible travel,
sensitive-resource step-up, unauthenticated deny).

## Project structure

```
zero-trust/
├── src/policies.py   # the individual signal rules (identity, device, ...)
├── src/engine.py     # combines rules into a trust score + decision
├── cli.py            # demo scenarios + JSON request input
├── tests/test_engine.py
└── data/sample_requests.json
```

## Honest limitations

- **Illustrative signals & weights.** Real deployments pull live data — MDM
  device posture, IdP risk scores, geo-IP, UEBA behavior analytics — and tune
  weights continuously. Here the signals are provided per request.
- **Rule-based, not ML-based.** Production systems increasingly add machine-
  learning risk scoring (which pairs naturally with my phishing/malware ML
  projects). This is the deterministic policy core such systems are built around.
- **Decision engine only.** A full Zero Trust architecture also needs a policy
  *enforcement* point (the gateway that actually blocks/allows traffic), identity
  providers, and continuous re-evaluation during a session.

## What I learned

The "never trust, always verify" model, turning multiple security signals into a
single risk-based access decision, why some signals must hard-override others,
why trust is contextual to the resource, and how enterprise access systems
(Conditional Access / BeyondCorp) reason about every request. A capstone tying
together the rule-engine and risk-scoring patterns from my earlier projects.

---
*Built as part of an ethical-hacking course. Modern enterprise security.*
