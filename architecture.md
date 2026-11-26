# Architecture

## Logical architecture
```mermaid
flowchart LR
 AD[AD DS lab] --> C[Read-only connectors]
 EN[Entra lab tenant] --> C
 AWS[AWS sandbox] --> C
 E[Wazuh / Zeek lab events] --> C
 C --> Q[Redis queue]
 Q --> W[Celery workers]
 W --> DB[(PostgreSQL RLS)]
 UI[Next.js console] --> API[FastAPI]
 API --> DB
 API --> P[Policy evaluator]
 W --> D[Detection engine]
 D --> DB
 W --> S[Splunk HEC]
 API --> A[Approval workflow]
 A --> X[Disabled-by-default lab executor]
```

## Stack and trust boundaries
Next.js/TypeScript frontend, FastAPI/Pydantic backend, SQLAlchemy/Alembic, PostgreSQL, Redis/Celery, Docker Compose, Terraform for optional sandbox resources. Use OIDC via a local development IdP (e.g. Keycloak) or authorised Entra tenant. Validate issuer, audience, signature, expiry and JWKS rotation. Use secure HTTP-only sessions or short-lived bearer tokens; do not store tokens in localStorage. TLS at reverse proxy; no public LDAP/Redis/Postgres. Connector worker runs inside lab network, outbound only where possible. Use explicit destination allowlists and TLS verification.

## Data model
All tenant-owned tables carry tenant_id, UUID primary key, timestamps and RLS. Use composite tenant-scoped foreign keys. Application DB role must not own tables or bypass RLS; FORCE RLS where appropriate. Set tenant context transaction-locally from validated auth; test pool reuse and worker jobs.
- tenants, users, role_bindings, connectors (secret references only), sync_runs
- identities (provider, external_id, type, status), groups, memberships, entitlements, assignments, graph_edges (evidence_id)
- events (provider_event_id, observed_at, ingested_at, source_type, redacted payload), findings (rule/version/status/severity), incidents, incident_events
- access_requests, approvals, grants (expires_at, external_ref, state), review_campaigns, review_items, lifecycle_tasks
- policies, policy_versions, decisions, remediation_plans, execution_attempts, evidence, audit_events, export_jobs, outbox
Unique keys on tenant/provider/external ID and tenant/provider event ID. Index event time, identity, severity, status and expiry. Audit events append-only for application roles; optional hash chaining detects changes but does not guarantee immutability against DB administrators.

## API contract
Prefix /api/v1; JSON; cursor pagination; UTC timestamps; request IDs; consistent problem details; 404 for inaccessible tenant resources; 409 for invalid transitions; 429 for throttling. Mutations require idempotency keys where applicable.
| Method | Endpoint | Purpose |
|---|---|---|
| GET/POST | /connectors | List/register connector configuration |
| POST | /connectors/{id}/sync | Queue authorised read-only sync |
| GET | /identities, /entitlements, /graph | Inventory and bounded graph traversal |
| GET | /findings, /events, /incidents | Risk and detection evidence |
| POST | /incidents/{id}/notes | Add investigation note |
| POST | /access-requests | Request scoped time-limited access |
| POST | /access-requests/{id}/decisions | Approve/reject independently |
| POST | /reviews | Create certification campaign |
| POST | /review-items/{id}/decision | Record owner decision |
| POST | /policies/evaluate | Preview policy decision |
| POST | /remediations | Create proposal |
| POST | /remediations/{id}/approve | Independent approval |
| POST | /remediations/{id}/execute | Lab-only execution after gate checks |
| GET | /audit, /reports | Scoped evidence and reports |

## Connector contracts
`discover(cursor) -> Page[IdentityRecord]`; `entitlements(cursor) -> Page[Assignment]`; `events(since,cursor) -> Page[Event]`; `health() -> CapabilityReport`. Include source, provider ID, timestamps, scope, completeness and errors. AD: LDAPS read-only service account and forwarded Windows events. Entra: Graph app-only permissions scoped to needed endpoints, admin consent only in owned tenant; use certificate credentials where feasible. AWS: STS AssumeRole with external ID and minimal read-only actions; CloudTrail read access. No raw secrets in responses. Handle throttling, pagination, expiry and unsupported features.

## State machines
Access: requested → reviewed → approved/rejected → scheduled → active → expired/revoked; failure → needs_attention. Remediation: draft → previewed → approved → executing → verified/failed → rollback_pending/rolled_back. Approver differs from requester; execution rechecks policy, target, expiry and evidence freshness. External calls use outbox/idempotency and reconciliation; no assumption of atomic cross-provider writes.

## Detection and risk
Normalise actor, target, action, outcome, IP, device, provider, time, source and evidence. Rules: repeated failures followed by success, privileged group addition, unexpected role assignment, new app credential, policy weakening, dormant account activity, unusual service principal activity, legacy authentication, unusual role assumption, missing audit coverage. Tune thresholds in lab; distinguish observed fact from inference. Map validated rules to ATT&CK techniques with version/source; e.g. Valid Accounts T1078 and Account Manipulation T1098. ICS mappings separately validated, not copied from enterprise.
Risk score 0–100: privilege 30, exposure 20, authentication weakness 20, suspicious activity 20, asset criticality 10. Unknown factors reported separately; do not present score as probability. Explain factors and version.

## Observability and recovery
Structured redacted logs, queue lag, sync freshness, detection latency, HEC delivery failures, expiry/revocation failures. Encrypted backups, restore drill, retention jobs, connector kill switch. No raw credentials in logs. Record RPO/RTO targets and measured restore time.
