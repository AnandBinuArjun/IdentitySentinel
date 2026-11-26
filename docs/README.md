# IdentitySentinel — Documentation Portal & Navigation Hub

Welcome to the **IdentitySentinel** technical documentation hub. All project specifications, architecture decision records, threat models, API contracts, operational runbooks, and verification evidence are organized below for rapid review by security architects, hiring managers, and engineering reviewers.

---

## 1. Root Specification & Governance Documents

| Document | Purpose & Audience |
|---|---|
| [README.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/README.md) | Executive overview, architecture highlights, quick-start commands, and master documentation map |
| [STATUS.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/STATUS.md) | 4-state implementation traceability matrix (`Planned` / `Implemented` / `Fixture-tested` / `Live-lab-tested`) across all 8 milestones and 12 modules |
| [PRD.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/PRD.md) | Product Requirements Document v1.0 (`M01`–`M12`, personas, non-functional requirements, release gates) |
| [architecture.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/architecture.md) | Logical architecture, trust boundaries, multi-tenant data model, API contract, state machines, and risk scoring |
| [design.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/design.md) | Dark enterprise UX design system (`#0B1220` / `#142033` / `#38BDF8`), 13 console screens, and WCAG 2.2 AA rules |
| [LAB.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/LAB.md) | Authorised isolated lab setup and exercises for AD DS, Microsoft Entra ID, AWS IAM, Splunk, Wazuh, and Zeek |
| [REPOSITORY.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/REPOSITORY.md) | Canonical monorepo directory structure across `apps/`, `packages/`, `migrations/`, `rules/`, `integrations/`, and `tests/` |
| [TESTING_DEPLOYMENT.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/TESTING_DEPLOYMENT.md) | Verification matrix, local Compose deployment contract, environment variables, and interview evidence checklist |
| [SECURITY.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/SECURITY.md) | Operational safety guardrails, read-only default enforcement, and technical security controls matrix |
| [CONTRIBUTING.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/CONTRIBUTING.md) | Engineering workflow, coding standards, RLS rules, and test execution guide |
| [CHANGELOG.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/CHANGELOG.md) | Milestone-by-milestone release changelog (`v1.0.0`) |
| [AGENTS.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/AGENTS.md) | Autonomous agent operating contract and safety boundaries |
| [ANTIGRAVITY_PROMPT.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/ANTIGRAVITY_PROMPT.md) | Master implementation specification prompt |

---

## 2. Deep-Dive Engineering Directories (`docs/`)

### A. Architecture Decision Records ([docs/adr/README.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/adr/README.md))
- [ADR 0001: Read-Only-First Security Architecture & Gated Lab Remediation](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/adr/0001-read-only-first-and-gated-remediation.md)
- [ADR 0002: Multi-Tenant Isolation with PostgreSQL Row-Level Security (RLS)](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/adr/0002-multi-tenant-postgresql-rls.md)
- [ADR 0003: OIDC Authentication, Server-Side RBAC & Separation of Duties](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/adr/0003-oidc-auth-rbac-and-sod.md)
- [ADR 0004: Evidence-Based Posture (`PASS`/`FAIL`/`UNKNOWN`/`ERROR`) & Deny-by-Default Zero Trust](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/adr/0004-evidence-based-posture-and-zero-trust.md)
- [ADR 0005: Append-Only Audit Trail with Cryptographic Hash Chaining & Splunk HEC Outbox](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/adr/0005-append-only-audit-and-siem-outbox.md)

### B. Threat Modeling ([docs/threat-model/STRIDE.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/threat-model/STRIDE.md))
- Trust boundaries, STRIDE threat matrix mapped to automated negative security tests, and residual production risk analysis.

### C. API Reference & Contracts ([docs/api/API_REFERENCE.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/api/API_REFERENCE.md))
- Complete `/api/v1` REST endpoint guide, RBAC permission matrix, request/response examples, and machine-readable OpenAPI 3.1 schema ([docs/api/openapi.json](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/api/openapi.json)).

### D. Operational Runbooks ([docs/runbooks/OPERATIONAL_RUNBOOKS.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/runbooks/OPERATIONAL_RUNBOOKS.md))
- Runbook 1: Tier-0 Identity Compromise & Group Escalation Response (`ITDR-002`)
- Runbook 2: Encrypted Backup, Retention & Cryptographic Hash-Chain Restore Drill
- Runbook 3: Authorised Lab Teardown, Credential Revocation & Zero-Cost Hygiene

### E. Verification Evidence & Demo Walkthrough (`docs/evidence/`)
- [VERIFICATION_REPORT.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/evidence/VERIFICATION_REPORT.md): 24/24 automated test execution report mapped to requirements.
- [DEMO_AND_SKILLS_MATRIX.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/evidence/DEMO_AND_SKILLS_MATRIX.md): 10-minute live portfolio walkthrough script and enterprise identity security skills matrix.
- [SPLUNK_DETECTIONS.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/integrations/splunk/searches/identitysentinel_detections.md): Validated Splunk SPL detection queries and delivery reconciliation searches.
