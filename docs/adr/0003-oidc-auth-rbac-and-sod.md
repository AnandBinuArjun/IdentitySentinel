# ADR 0003: OIDC Authentication, Server-Side RBAC & Separation of Duties

- **Status**: Accepted
- **Date**: 2026-11-26

## Context
Enterprise identity consoles require strong authentication, strict role separation, and resistance against privilege escalation or self-approval of sensitive access grants.

## Decision
1. **OIDC JWT Verification**: The API validates Bearer tokens against configured `OIDC_ISSUER`, `OIDC_AUDIENCE`, cryptographic signature (JWKS / RSA / HMAC test keys), `exp`, and `nbf`. Tokens are never persisted in browser `localStorage` in production flows (HTTP-only session cookies or memory-scoped short-lived tokens).
2. **Five Enforced Personas**:
   - `security_analyst`: View inventory/graph/findings/events, manage incidents and investigation notes, draft remediation proposals.
   - `identity_engineer`: Run syncs, evaluate Zero Trust policies, propose PAM requests, run posture and JML simulations.
   - `access_owner`: Approve/reject PAM access requests, record IGA review decisions, independently approve remediation proposals.
   - `auditor`: Read-only access to inventory, posture, audit logs, and compliance reports.
   - `administrator`: Manage connectors, retention, and lab settings, but **cannot** bypass Separation of Duties or self-approve PAM/remediation requests.
3. **Strict Separation of Duties (SoD)**: All approval endpoints enforce `actor.user_id != request.requester_id` server-side.

## Consequences
- No single persona (including `administrator`) can unilaterally request and approve privileged access or execute live remediations.
