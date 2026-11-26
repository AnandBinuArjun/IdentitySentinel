# ADR 0004: Evidence-Based Posture (`PASS`/`FAIL`/`UNKNOWN`/`ERROR`) & Deny-by-Default Zero Trust

- **Status**: Accepted
- **Date**: 2026-11-26

## Context
Many security tools falsely report a control as "Passing" when an API returns zero violations due to missing Graph/IAM permissions, missing Entra ID P1/P2 licences, or incomplete telemetry.

## Decision
1. **Four-State Posture Evaluation**: Every posture and Conditional Access rule returns one of:
   - `PASS`: Explicit positive evidence proves compliance.
   - `FAIL`: Explicit evidence proves a policy violation or exposure.
   - `UNKNOWN`: Required provider capability, licence (e.g., Entra ID P1/P2 for Conditional Access/SignInLogs), or read permission was absent or unverified.
   - `ERROR`: Adapter or evaluation runtime error occurred.
2. **Never Conflate Missing Data with Compliance**: Missing permissions or `UNKNOWN` capabilities never count toward a `PASS` rate.
3. **Deny-by-Default Zero Trust Engine**: Policy evaluation defaults to `DENY`. If any required signal (MFA verification, device compliance, session risk score, or network zone) is missing from the evaluation context, the engine returns `DENY` (or `UNKNOWN` with access denied) and records the exact missing signal and policy version.
4. **Risk Scoring with Explicit Unknowns**: Identity risk scores (0–100: Privilege 30, Exposure 20, Auth Weakness 20, Suspicious Activity 20, Asset Criticality 10) report unknown factors separately rather than assuming zero risk.

## Consequences
- Reviewers and auditors can immediately distinguish between verified security controls and visibility gaps.
