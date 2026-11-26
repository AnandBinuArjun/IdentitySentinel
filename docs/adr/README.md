# Architecture Decision Records (ADR) Index

This directory records key architectural decisions, trade-offs, and security invariants for **IdentitySentinel**.

| ADR ID | Title | Status | Date | Summary |
|---|---|---|---|---|
| [ADR 0001](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/adr/0001-read-only-first-and-gated-remediation.md) | Read-Only-First Security Architecture & Gated Lab Remediation | Accepted | 2026-11-26 | Enforces read-only connectors by default, indirect `ref://` secret URIs, and a 5-gate state machine (`LAB_EXECUTION_ENABLED=false` default) for remediation proposals. |
| [ADR 0002](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/adr/0002-multi-tenant-postgresql-rls.md) | Multi-Tenant Isolation with PostgreSQL Row-Level Security (RLS) | Accepted | 2026-11-26 | Combines PostgreSQL `ENABLE` + `FORCE ROW LEVEL SECURITY` (`sentinel_app` non-superuser role) with transaction-local `app.current_tenant_id` and ORM session guards. |
| [ADR 0003](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/adr/0003-oidc-auth-rbac-and-sod.md) | OIDC Authentication, Server-Side RBAC & Separation of Duties | Accepted | 2026-11-26 | Enforces JWT claim/signature validation, 5 RBAC personas, and server-side rejection of self-approval across PAM and remediation workflows. |
| [ADR 0004](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/adr/0004-evidence-based-posture-and-zero-trust.md) | Evidence-Based Posture (`PASS`/`FAIL`/`UNKNOWN`/`ERROR`) & Deny-by-Default Zero Trust | Accepted | 2026-11-26 | Ensures missing permissions or unverified licences yield `UNKNOWN` (never `PASS`), and missing Zero Trust signals yield `UNKNOWN` / `DENY`. |
| [ADR 0005](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/adr/0005-append-only-audit-and-siem-outbox.md) | Append-Only Audit Trail with Cryptographic Hash Chaining & Splunk HEC Outbox | Accepted | 2026-11-26 | Chains `audit_events` per tenant with SHA-256 (`prev_hash` -> `entry_hash`) and exports redacted telemetry to Splunk HEC via a retry/Dead-Letter Queue outbox. |
