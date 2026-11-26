# Changelog

All notable milestones and verification gates for **IdentitySentinel** are documented in this file.

---

## [1.0.0] — 2026-11-26

### Added
- **Milestone 1 (Foundation, Auth, RBAC, PostgreSQL RLS & Audit)**:
  - OIDC JWT validation (`iss`, `aud`, `exp`, `nbf`, `"none"` rejection, JWKS `kid` rotation) and 5-persona server-side RBAC in [apps/api/auth.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/apps/api/auth.py).
  - Multi-tenant database schema ([apps/api/models.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/apps/api/models.py)), PostgreSQL Row-Level Security Alembic migration ([migrations/versions/0001_initial_rls.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/migrations/versions/0001_initial_rls.py)), and ORM pool-safe session guards ([apps/api/database.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/apps/api/database.py)).
  - Append-only SHA-256 hash-chained audit trail with recursive secret redaction in [apps/api/audit.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/apps/api/audit.py).
  - Docker Compose stack ([compose.yaml](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/compose.yaml)), GitHub Actions CI pipeline ([.github/workflows/ci.yml](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/.github/workflows/ci.yml)), and ADRs 0001–0005 ([docs/adr/README.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/adr/README.md)).
- **Milestone 2 (Inventory, Read-Only Adapters, Cycle-Safe Graph & Posture)**:
  - Read-only connectors for Active Directory LDAPS, Microsoft Entra ID Graph v1.0, AWS IAM/STS (`ExternalId` enforced), Wazuh EDR, Zeek NDR, and deterministic synthetic fixtures under `packages/connectors/`.
  - Cycle-safe bounded BFS Identity Graph engine with per-edge `evidence_id` in [packages/identity_graph/__init__.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/packages/identity_graph/__init__.py).
  - 13 versioned posture, Conditional Access, PAM, IGA, and ICS rules (`PASS`/`FAIL`/`UNKNOWN`/`ERROR`) in [packages/posture/__init__.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/packages/posture/__init__.py) and [rules/posture/catalog.yaml](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/rules/posture/catalog.yaml).
- **Milestone 3 (PAM, IGA & Zero Trust Policy Evaluator)**:
  - PAM time-limited access requests, dual independent approval (self-approval blocked), and idempotent expiry worker in [packages/governance/pam/__init__.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/packages/governance/pam/__init__.py).
  - IGA certification campaigns, Separation of Duties rules (`SOD-FIN-001`, `SOD-IAM-002`, `SOD-OT-003`), and non-destructive Joiner/Mover/Leaver simulator in [packages/governance/iga/__init__.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/packages/governance/iga/__init__.py).
  - Deny-by-default Zero Trust evaluator in [packages/policy/__init__.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/packages/policy/__init__.py).
- **Milestone 4 (ITDR, SIEM/Splunk HEC, EDR/NDR & Simulated ICS/OT)**:
  - Event deduplication, late-arrival chronological ordering, 0–100 risk score calculator with explicit `unknown_factors`, and 8 ITDR & ICS detections (`ITDR-001`..`ITDR-007`, `ICS-ITDR-001`) in [packages/detection/__init__.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/packages/detection/__init__.py).
  - Splunk HEC exporter with TLS verification, retry backoff, Dead-Letter Queue (DLQ), and SPL detection searches/dashboards under `integrations/splunk/`.
  - Separate **ATT&CK for ICS v15** mappings (`T0859`, `T0886`) in [rules/ics/catalog.yaml](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/rules/ics/catalog.yaml).
- **Milestone 5 (Controlled Remediation & Redacted Reporting)**:
  - Multi-gated remediation state machine (`LAB_EXECUTION_ENABLED=false` default, dry-run preview, rollback template, SoD approval, target allowlist, approval expiry, evidence freshness, and ICS Plant Supervisor sign-off) in [packages/remediation/__init__.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/packages/remediation/__init__.py).
  - Source-labelled executive reports and redacted CSV/JSON exports in [packages/reporting/__init__.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/packages/reporting/__init__.py).
- **Milestone 6 (FastAPI `/api/v1` & 13-Screen Dark Enterprise Console)**:
  - Full `/api/v1` REST API ([apps/api/main.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/apps/api/main.py)), standalone interactive console ([apps/api/console_ui.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/apps/api/console_ui.py)), and Next.js 14 TypeScript console ([apps/web/src/app/page.tsx](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/apps/web/src/app/page.tsx)).
- **Milestones 7 & 8 (Verification Matrix, Local Authorised Lab Harness & Release Docs)**:
  - 24/24 passing tests across unit, integration, security negative, backup/restore, benchmark, E2E, and local authorised lab harness ([tests/integration/test_m8_live_lab_harness.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/tests/integration/test_m8_live_lab_harness.py)).
