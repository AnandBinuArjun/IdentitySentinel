# ADR 0001: Read-Only-First Security Architecture & Gated Lab Remediation

- **Status**: Accepted
- **Date**: 2026-11-26

## Context
Identity security platforms interact with Tier-0 assets (Active Directory Domain Controllers, Microsoft Entra ID directories, and AWS IAM control planes). Autonomous or unverified write operations risk catastrophic operational outages, privilege lockouts, or unintended modifications to external environments.

## Decision
1. **Read-Only Default**: All identity and telemetry connectors (`ad`, `entra`, `aws`, `wazuh`, `zeek`, `fixtures`) implement strictly read-only discovery (`discover`, `entitlements`, `events`, `health`).
2. **No Raw Secret Storage**: Connectors reference secrets via indirect secret URIs (`ref://env/...` or `ref://vault/...`). Raw credentials, tokens, or private keys are rejected at validation time and never stored in PostgreSQL or returned via API responses.
3. **Multi-Gate Controlled Remediation**: Any state-changing remediation proposal follows a strict state machine (`draft -> previewed -> approved -> executing -> verified/failed -> rollback_pending/rolled_back`). Execution is blocked unless:
   - `LAB_EXECUTION_ENABLED=true` is explicitly configured in the server environment.
   - The target host/tenant is explicitly listed in `LAB_TARGET_ALLOWLIST`.
   - A dry-run impact preview has been recorded.
   - An independent approver (`approver_id != requester_id`) has approved the proposal within `APPROVAL_EXPIRY_MINUTES`.
   - Supporting evidence is fresher than `EVIDENCE_MAX_AGE_MINUTES`.

## Consequences
- Zero risk of accidental directory modifications during evaluation, testing, or default lab operation.
- Clear audit trail and Separation of Duties (SoD) for every remediation step.
