# IdentitySentinel — REST API Reference (`/api/v1`)

- **Base URL**: `http://127.0.0.1:8000`
- **Interactive Swagger UI**: `http://127.0.0.1:8000/docs`
- **Machine-Readable Schema**: [docs/api/openapi.json](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/api/openapi.json)
- **Authentication**: Bearer OIDC JWT (`Authorization: Bearer <token>`) or HTTP-only session cookie (`sentinel_session`).
- **Tenant Isolation**: Tenant context is extracted cryptographically from the validated JWT `tenant_id` claim and bound transaction-locally to PostgreSQL Row-Level Security (`app.current_tenant_id`). Cross-tenant lookups return `404 Not Found`.

---

## 1. Endpoint Catalog & RBAC Permission Matrix

| Method | Endpoint | Required Permission | Allowed Personas | Purpose |
|---|---|---|---|---|
| `GET` | `/api/v1/health` | Public | All | Service health, read-only default status, and `lab_execution_enabled` flag |
| `POST` | `/api/v1/auth/dev-token` | Dev/Lab Only | All (Non-Prod) | Issue signed OIDC JWT for testing RBAC personas & Separation of Duties |
| `GET` | `/api/v1/overview` | `inventory:read` | All 5 Personas | Real database counts, posture summary (`PASS`/`FAIL`/`UNKNOWN`/`ERROR`), connector freshness |
| `GET` | `/api/v1/connectors` | `inventory:read` | All 5 Personas | List registered connectors (indirect `ref://` secret URIs only) and Splunk HEC health |
| `POST` | `/api/v1/connectors` | `connectors:write` | `administrator` | Register a read-only connector (validates `ldaps`/`https` scheme, SSRF allowlist, and `ref://` secret) |
| `POST` | `/api/v1/connectors/{id}/sync` | `connectors:sync` | `identity_engineer`, `administrator` | Trigger idempotent read-only discovery, graph build, posture check, and ITDR correlation |
| `GET` | `/api/v1/identities` | `inventory:read` | All 5 Personas | Searchable, cursor-paginated hybrid identities with 0–100 risk score and `unknown_factors` |
| `GET` | `/api/v1/identities/{id}` | `inventory:read` | All 5 Personas | Single identity detail & evidence (returns `404` on cross-tenant IDOR attempt) |
| `GET` | `/api/v1/entitlements` | `inventory:read` | All 5 Personas | List AD groups, Entra directory/app roles, AWS IAM policies, and OT zone conduits |
| `GET` | `/api/v1/graph` | `graph:read` | All 5 Personas | Cycle-safe bounded BFS graph traversal returning transitive privilege paths and `evidence_id` per hop |
| `GET` | `/api/v1/findings` | `findings:read` | All 5 Personas | List versioned posture, Conditional Access, PAM, IGA, and ICS findings |
| `GET` | `/api/v1/events` | `events:read` | `security_analyst`, `identity_engineer`, `auditor`, `administrator` | List normalized, redacted telemetry events across AD, Entra, AWS, Wazuh, Zeek, and ICS |
| `GET` | `/api/v1/incidents` | `incidents:read` | `security_analyst`, `identity_engineer`, `auditor`, `administrator` | List correlated ITDR & ICS incidents with MITRE ATT&CK mappings and observed facts vs inference |
| `POST` | `/api/v1/incidents/{id}/notes` | `incidents:write` | `security_analyst`, `administrator` | Append an investigation note and update incident status |
| `GET` | `/api/v1/access-requests` | `access_requests:read` | `identity_engineer`, `access_owner`, `auditor`, `administrator` | List time-limited PAM requests and active/expired grants |
| `POST` | `/api/v1/access-requests` | `access_requests:create` | `identity_engineer`, `administrator` | Request time-limited privileged access (automatically checks IGA Separation of Duties rules) |
| `POST` | `/api/v1/access-requests/{id}/decisions` | `access_requests:decide` | `access_owner`, `administrator` | Independently approve/reject PAM request (blocks self-approval with `403` and duplicate approver with `409`) |
| `GET` | `/api/v1/reviews` | `reviews:read` | `identity_engineer`, `access_owner`, `auditor`, `administrator` | List IGA certification campaigns, review items, and simulated JML lifecycle runs |
| `POST` | `/api/v1/reviews` | `reviews:create` | `access_owner`, `administrator` | Create a new access certification campaign |
| `POST` | `/api/v1/review-items/{id}/decision` | `reviews:decide` | `access_owner` | Record owner review decision (`keep`, `revoke`, `escalate`) |
| `POST` | `/api/v1/reviews/jml-simulate` | `lifecycle:simulate` | `identity_engineer`, `administrator` | Execute a non-destructive Joiner/Mover/Leaver simulation (`live_account_modified: false`) |
| `POST` | `/api/v1/policies/evaluate` | `policies:evaluate` | `security_analyst`, `identity_engineer`, `auditor`, `administrator` | Evaluate Zero Trust access context with deny-by-default semantics |
| `GET` | `/api/v1/remediations` | `remediations:read` | All 5 Personas | List controlled remediation proposals, dry-run previews, and rollback plans |
| `POST` | `/api/v1/remediations` | `remediations:propose` | `security_analyst`, `identity_engineer`, `administrator` | Create a remediation proposal and generate a dry-run impact preview |
| `POST` | `/api/v1/remediations/{id}/approve` | `remediations:approve` | `access_owner`, `administrator` | Independently approve remediation (`403` if self-approving or if ICS proposal lacks `plant_supervisor_signoff`) |
| `POST` | `/api/v1/remediations/{id}/execute` | `remediations:execute` | `administrator` | Execute dry-run verification or gated lab write (`403` if `LAB_EXECUTION_ENABLED=false` when `dry_run=false`) |
| `GET` | `/api/v1/audit` | `audit:read` | `security_analyst`, `auditor`, `administrator` | List append-only audit events and verify SHA-256 cryptographic hash chain integrity |
| `GET` | `/api/v1/reports` | `reports:read` | All 5 Personas | Generate provenance-labelled executive summaries and redacted CSV/JSON exports |
| `GET` | `/api/v1/settings` | `inventory:read` | All 5 Personas | Inspect tenant retention policies, allowlisted targets, and connector kill switch |
| `POST` | `/api/v1/settings` | `settings:write` | `administrator` | Update retention settings or toggle the emergency connector kill switch |

---

## 2. Error Response Semantics

- `400 Bad Request`: Validation error, disallowed transport scheme (`ldap://` or `http://`), SSRF host block, or raw secret string detected instead of `ref://`.
- `401 Unauthorized`: Missing, malformed, expired, or invalid OIDC JWT signature / issuer / audience / JWKS `kid`.
- `403 Forbidden`: Server-side RBAC denial, Separation of Duties self-approval attempt, missing ICS Plant Supervisor sign-off, or live execution attempted when `LAB_EXECUTION_ENABLED=false`.
- `404 Not Found`: Resource does not exist or belongs to a different tenant (prevents cross-tenant IDOR enumeration).
- `409 Conflict`: Invalid state machine transition, duplicate approver on dual-approval PAM request, or sync triggered while `connector_kill_switch` is active.
