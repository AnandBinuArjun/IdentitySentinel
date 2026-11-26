# ADR 0005: Append-Only Audit Trail with Cryptographic Hash Chaining & Splunk HEC Outbox

- **Status**: Accepted
- **Date**: 2026-11-26

## Context
Security governance platforms must maintain tamper-evident audit logs and reliable SIEM export pipelines that survive transient network outages or Splunk HEC throttling.

## Decision
1. **Append-Only Audit with SHA-256 Hash Chaining**: Every state mutation writes an `AuditEvent` containing `prev_hash` (the `entry_hash` of the preceding event for that tenant, or `GENESIS`) and `entry_hash = SHA256(tenant_id | seq | timestamp | actor_id | action | target_id | outcome | prev_hash)`. An integrity verification endpoint checks the entire chain and flags tampering. (As documented in `architecture.md`, hash chaining detects application-level or unauthorized row edits, though it does not replace external WORM storage against a malicious database superuser.)
2. **Transactional Outbox & Dead-Letter Queue for Splunk HEC**: SIEM exports are written to an `outbox` table with redacted payloads, exported via TLS-verified HTTP requests with exponential backoff, and transitioned to `dead_letter` after max retries with full reconciliation metrics.

## Consequences
- Tamper-evident audit history per tenant and zero silent event loss during SIEM delivery failures.
