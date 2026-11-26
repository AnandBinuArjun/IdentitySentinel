# IdentitySentinel — Hybrid Identity Security & Governance Platform

[![Verification Suite](https://img.shields.io/badge/pytest-24%20passed-4ADE80)](#quick-start--verification)
[![Architecture](https://img.shields.io/badge/architecture-Read--Only--First-38BDF8)](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/architecture.md)
[![Tenant Isolation](https://img.shields.io/badge/PostgreSQL-Row--Level%20Security-38BDF8)](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/migrations/versions/0001_initial_rls.py)
[![License](https://img.shields.io/badge/license-Apache%202.0-A7B6CA)](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/LICENSE)

**IdentitySentinel** is a read-only-first hybrid identity security and governance platform designed for authorised lab environments and cybersecurity engineering portfolio demonstration. It implements 12 integrated product modules across **Active Directory (LDAPS & Windows Security Events)**, **Microsoft Entra ID (Graph v1.0 & Conditional Access)**, **AWS IAM & CloudTrail (STS AssumeRole)**, **Cycle-Safe Identity Graph & Attack-Path Analysis**, **Privileged Access Management (PAM)**, **Identity Governance & Administration (IGA)**, **Identity Threat Detection & Response (ITDR)**, **Deny-by-Default Zero Trust Policy Evaluation**, **Splunk SIEM / Wazuh EDR / Zeek NDR**, **Multi-Gated Controlled Remediation**, and **Simulated ICS/OT Identity Security**.

> **Truthfulness & Safety Notice**: IdentitySentinel is a functional engineering portfolio platform with deterministic synthetic fixtures, a local authorised lab protocol harness, and read-only lab adapters. It is not a commercial PAM/IGA product replacement, does not claim credential vaulting, and defaults all live execution paths to disabled (`LAB_EXECUTION_ENABLED=false`). Every feature is tracked across four distinct states (`Planned`, `Implemented`, `Fixture-tested`, `Live-lab-tested`) in [STATUS.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/STATUS.md).

---

## 1. Complete Documentation Map

All markdown documents in the repository are organized into three logical tiers for fast navigation:

### Tier 1 — Executive & Product Specifications (Root)
- **[README.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/README.md)** — Master project overview, architecture summary, quick-start commands, and documentation index.
- **[STATUS.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/STATUS.md)** — Live 4-state requirements traceability matrix across all 8 milestones and 12 product modules (`24/24 tests passing`).
- **[PRD.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/PRD.md)** — Product Requirements Document v1.0 (`M01`–`M12`, personas, non-functional benchmarks, release gates).
- **[architecture.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/architecture.md)** — System architecture, trust boundaries, multi-tenant RLS data model, `/api/v1` contract, state machines, and 0–100 risk model.
- **[design.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/design.md)** — Dark enterprise console design system (`#0B1220` / `#142033` / `#38BDF8`), 13 console screens, and WCAG 2.2 AA accessibility rules.
- **[REPOSITORY.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/REPOSITORY.md)** — Monorepo layout across `apps/`, `packages/`, `migrations/`, `rules/`, `integrations/`, `infrastructure/`, `fixtures/`, `tests/`, and `docs/`.

### Tier 2 — Security Governance, Operations & Lab Guides (Root)
- **[SECURITY.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/SECURITY.md)** — Read-only-first security policy, multi-gated remediation rules, secret hygiene, and enforced technical controls.
- **[LAB.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/LAB.md)** — Step-by-step instructions for running authorised isolated lab exercises across AD DS, Entra ID, AWS, Splunk, Wazuh, and Zeek.
- **[TESTING_DEPLOYMENT.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/TESTING_DEPLOYMENT.md)** — Verification test matrix, Docker Compose deployment guide, environment contract, and interview evidence checklist.
- **[CONTRIBUTING.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/CONTRIBUTING.md)** — 8-step engineering discipline, coding standards, RLS invariants, and verification commands.
- **[CHANGELOG.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/CHANGELOG.md)** — Release history across Milestones 1 through 8 (`v1.0.0`).
- **[AGENTS.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/AGENTS.md)** & **[ANTIGRAVITY_PROMPT.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/ANTIGRAVITY_PROMPT.md)** — Agent operating contract and master build specification.

### Tier 3 — Deep-Dive Engineering Reference ([docs/README.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/README.md))
- **Architecture Decision Records ([docs/adr/README.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/adr/README.md))**:
  - [ADR 0001: Read-Only-First Security Architecture & Gated Lab Remediation](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/adr/0001-read-only-first-and-gated-remediation.md)
  - [ADR 0002: Multi-Tenant Isolation with PostgreSQL Row-Level Security (RLS)](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/adr/0002-multi-tenant-postgresql-rls.md)
  - [ADR 0003: OIDC Authentication, Server-Side RBAC & Separation of Duties](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/adr/0003-oidc-auth-rbac-and-sod.md)
  - [ADR 0004: Evidence-Based Posture (`PASS`/`FAIL`/`UNKNOWN`/`ERROR`) & Deny-by-Default Zero Trust](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/adr/0004-evidence-based-posture-and-zero-trust.md)
  - [ADR 0005: Append-Only Audit Trail with Cryptographic Hash Chaining & Splunk HEC Outbox](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/adr/0005-append-only-audit-and-siem-outbox.md)
- **Threat Model**: [docs/threat-model/STRIDE.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/threat-model/STRIDE.md)
- **API Reference & OpenAPI 3.1**: [docs/api/API_REFERENCE.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/api/API_REFERENCE.md) & [docs/api/openapi.json](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/api/openapi.json)
- **Operational Runbooks**: [docs/runbooks/OPERATIONAL_RUNBOOKS.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/runbooks/OPERATIONAL_RUNBOOKS.md)
- **Verification Report & Demo Walkthrough**: [docs/evidence/VERIFICATION_REPORT.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/evidence/VERIFICATION_REPORT.md) & [docs/evidence/DEMO_AND_SKILLS_MATRIX.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/docs/evidence/DEMO_AND_SKILLS_MATRIX.md)
- **Splunk SPL Detection Pack**: [integrations/splunk/searches/identitysentinel_detections.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/integrations/splunk/searches/identitysentinel_detections.md)

---

## 2. All 12 Product Modules at a Glance

| # | Module | Key Capabilities Implemented | Source Package |
|---|---|---|---|
| **1** | Active Directory Integration | LDAPS (`ldaps://`) enforcement, Tier-0 admin & Kerberoasting SPN discovery, Windows Events `4624/4625/4728` | [packages/connectors/ad](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/packages/connectors/ad/__init__.py) |
| **2** | Microsoft Entra ID Integration | Read-only Graph v1.0 scopes, `@odata.nextLink` SSRF guard, P1/P2 licence awareness, service principal secret audit | [packages/connectors/entra](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/packages/connectors/entra/__init__.py) |
| **3** | AWS IAM Integration | STS `AssumeRole` with mandatory `ExternalId`, cross-account trust audit, static key rotation & CloudTrail STS events | [packages/connectors/aws](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/packages/connectors/aws/__init__.py) |
| **4** | Identity Inventory & Attack-Path Graph | Cycle-safe bounded BFS traversal of nested groups & roles with mandatory `evidence_id` on every hop | [packages/identity_graph](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/packages/identity_graph/__init__.py) |
| **5** | Privileged Access Management (PAM) | Standing privilege discovery, time-limited elevation requests, dual independent approval, idempotent expiry worker | [packages/governance/pam](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/packages/governance/pam/__init__.py) |
| **6** | Identity Governance & Admin (IGA) | Access certification campaigns, owner decisions, toxic-role SoD rules (`SOD-FIN-001`), non-destructive JML simulator | [packages/governance/iga](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/packages/governance/iga/__init__.py) |
| **7** | Identity Threat Detection (ITDR) | Event deduplication, late-arrival ordering, 0–100 risk score + explicit unknowns, 7 enterprise ITDR correlation rules | [packages/detection](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/packages/detection/__init__.py) |
| **8** | Conditional Access Assessment | Evaluates report-only gaps (`CA-001`), break-glass FIDO2 exclusions (`CA-002`), and licence/permission `UNKNOWN` states | [packages/posture](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/packages/posture/__init__.py) |
| **9** | Zero Trust Policy Evaluation | Deny-by-default context evaluator across MFA, FIDO2, device compliance, session risk, and OT maintenance windows | [packages/policy](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/packages/policy/__init__.py) |
| **10** | SIEM (Splunk), EDR (Wazuh) & NDR (Zeek) | TLS-verified Splunk HEC outbox with retry backoff & DLQ, SPL detection pack, Wazuh & Zeek Kerberos RC4 correlation | [integrations/splunk](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/integrations/splunk/searches/identitysentinel_detections.md) |
| **11** | Controlled Remediation & Reporting | Dry-run impact preview, rollback generator, SoD approval, `LAB_EXECUTION_ENABLED=false` guard, redacted CSV/JSON exports | [packages/remediation](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/packages/remediation/__init__.py), [packages/reporting](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/packages/reporting/__init__.py) |
| **12** | Simulated ICS/OT Identity Security | Purdue Level 2 HMI & Level 3.5 vendor conduit scenarios, **ATT&CK for ICS v15** mappings (`T0859`, `T0886`), Plant Supervisor gate | [rules/ics/catalog.yaml](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/rules/ics/catalog.yaml) |

---

## 3. Quick Start & Verification

### 1. Execute the Full Automated Verification Matrix (`24 passed`)
```powershell
python -m pytest -v
```

### 2. Start the Local Console & API Server (`http://127.0.0.1:8000`)
```powershell
python -m uvicorn apps.api.main:app --host 127.0.0.1 --port 8000
```
- **13-Screen Interactive Enterprise Console**: `http://127.0.0.1:8000/`
- **Interactive OpenAPI / Swagger Docs**: `http://127.0.0.1:8000/docs`
- **Health Endpoint**: `http://127.0.0.1:8000/api/v1/health`

### 3. Run via Docker Compose
```powershell
docker compose -f compose.yaml up -d --build
```
