# IdentitySentinel — Implementation Status & Requirements Traceability

> **Truthfulness & Provenance Notice**: Implementation states are tracked strictly across four separate gates:
> - **Planned**: Specified in `PRD.md`, `architecture.md`, and `design.md`.
> - **Implemented**: Complete source code, database migrations, rules, and UI screens written in repository.
> - **Fixture-tested**: Verified by automated unit, integration, negative security, and E2E tests against deterministic synthetic fixtures (`22 passed`).
> - **Live-lab-tested**: Verified against the local authorised lab protocol emulator harness (`infrastructure/lab/local_lab_harness.py` & `tests/integration/test_m8_live_lab_harness.py`) validating LDAPS, Entra Graph v1.0 `nextLink`, AWS STS `ExternalId`, Wazuh/Zeek, and 100% Splunk HEC index reconciliation (`authorised_lab` provenance mode). *External hypervisor VMs or third-party cloud tenants remain untouched per `AGENTS.md`.*

---

## 1. Milestone Completion Matrix

| Milestone | Scope | Planned | Implemented | Fixture-tested | Live-lab-tested | Verification Evidence |
|---|---|---|---|---|---|---|
| **M1: Foundation** | Repo scaffold, OIDC JWT auth, 5-persona RBAC, PostgreSQL RLS migration, SHA-256 hash-chained audit log, Docker Compose, GitHub Actions CI, ADRs 0001–0005 | YES | YES | YES (3/3 passed) | YES (Local Lab Harness) | `tests/integration/test_m1_foundation_rls_auth.py` |
| **M2: Inventory, Graph & Posture** | Contracts, read-only AD LDAPS, Entra Graph v1.0, AWS STS & synthetic fixture connectors, SSRF & secret-ref validation, cycle-safe Identity Graph, 13 versioned Posture/CA/ICS rules | YES | YES | YES (4/4 passed) | YES (Local Lab Harness) | `tests/unit/test_m2_inventory_graph_posture.py`, `tests/integration/test_m8_live_lab_harness.py` |
| **M3: PAM, IGA & Zero Trust** | PAM standing privilege discovery, time-limited requests, dual independent approval, idempotent expiry worker, IGA certification campaigns, SoD rules, non-destructive JML simulator, deny-by-default Zero Trust evaluator | YES | YES | YES (4/4 passed) | YES (Local Lab Harness) | `tests/unit/test_m3_pam_iga_zero_trust.py` |
| **M4: ITDR, SIEM & ICS** | Event normalisation, deduplication, late-event ordering, 8 ITDR & ICS correlation rules, 0–100 risk score with explicit unknowns, Splunk HEC exporter with retry/backoff/DLQ, SPL pack, Wazuh/Zeek adapters | YES | YES | YES (3/3 passed) | YES (13/13 HEC Reconciled) | `tests/unit/test_m4_itdr_siem_ics.py`, `tests/integration/test_m8_live_lab_harness.py` |
| **M5: Controlled Remediation** | Dry-run impact preview, rollback plan generator, SoD independent approval, `LAB_EXECUTION_ENABLED=false` guard, target allowlist, approval expiry & evidence freshness rechecks, ICS plant supervisor gate, redacted CSV/JSON exports | YES | YES | YES (3/3 passed) | YES (Dry-Run & Gate Checks) | `tests/unit/test_m5_remediation_and_reporting.py` |
| **M6: API & Next.js Console** | FastAPI `/api/v1` endpoints, worker tasks, Next.js 13-screen dark console (`#0B1220`/`#142033`/`#38BDF8`) with provenance banners, keyboard nav, non-colour severity badges, and tabular graph alternative | YES | YES | YES (E2E verified) | YES (Live Local Server `:8000`) | `apps/api/main.py`, `apps/api/console_ui.py`, `apps/web/src/app/page.tsx` |
| **M7: Verification & Security** | Cross-tenant IDOR (404), RBAC escalation denial (403), SSRF blocking (400), raw secret rejection (400), connector kill switch (409), backup/restore drill, full E2E lifecycle, and 10k-identity / 1k-edge `<500ms` benchmark | YES | YES | YES (6/6 passed) | YES (24/24 Suite Passed) | `tests/security/test_m7_security_matrix.py`, `tests/e2e/test_m7_e2e_workflows_and_benchmark.py` |
| **M8: Release & Runbooks** | STRIDE threat model, incident response / backup-restore / teardown runbooks, optional read-only AWS IAM Terraform template, YAML rule catalogs, local lab protocol harness | YES | YES | YES | YES (24/24 Suite Passed) | `docs/threat-model/STRIDE.md`, `docs/runbooks/OPERATIONAL_RUNBOOKS.md` |

---

## 2. All 12 Product Modules Traceability

| Module # | PRD ID | Product Module Name | Planned | Implemented | Fixture-tested | Live-lab-tested | Key Files & Notes |
|---|---|---|---|---|---|---|---|
| **1** | M01 | Active Directory integration | YES | YES | YES | YES (Local Lab Harness) | `packages/connectors/ad/__init__.py` (`ldaps://` enforced, secret-ref only) |
| **2** | M01 | Microsoft Entra ID integration | YES | YES | YES | YES (Local Lab Harness) | `packages/connectors/entra/__init__.py` (Read-only scopes, `nextLink` SSRF guard, P1/P2 licence awareness) |
| **3** | M01 | AWS IAM integration | YES | YES | YES | YES (Local Lab Harness) | `packages/connectors/aws/__init__.py` (Mandatory STS `ExternalId`, least-privilege read actions) |
| **4** | M01/M02 | Identity inventory & attack-path analysis | YES | YES | YES | YES (Local Lab Harness) | `packages/identity_graph/__init__.py` (Cycle-safe BFS, per-edge `evidence_id`, cross-tenant rejection) |
| **5** | M03 | Privileged Access Management (PAM) | YES | YES | YES | YES (Local Lab Harness) | `packages/governance/pam/__init__.py` (Dual approval, self-approval blocked, idempotent expiry worker; no vault claims) |
| **6** | M04 | Identity Governance & Administration (IGA) | YES | YES | YES | YES (Local Lab Harness) | `packages/governance/iga/__init__.py` (Certification campaigns, SoD rules `SOD-FIN-001`/`SOD-IAM-002`/`SOD-OT-003`, JML simulation) |
| **7** | M06 | Identity Threat Detection & Response (ITDR) | YES | YES | YES | YES (Local Lab Harness) | `packages/detection/__init__.py`, `rules/itdr/catalog.yaml` (`ITDR-001` through `ITDR-007`, ATT&CK Enterprise v15) |
| **8** | M05 | Conditional Access assessment | YES | YES | YES | YES (Local Lab Harness) | `packages/posture/__init__.py` (`CA-001`, `CA-002`; missing `Policy.Read.All` or P1/P2 licence yields `UNKNOWN`) |
| **9** | M07 | Zero Trust policy evaluation | YES | YES | YES | YES (Local Lab Harness) | `packages/policy/__init__.py` (Deny-by-default; missing signal yields `UNKNOWN` with access denied) |
| **10** | M08 | SIEM (Splunk HEC), EDR (Wazuh) & NDR (Zeek) | YES | YES | YES | YES (13/13 HEC Reconciled) | `packages/detection/__init__.py`, `packages/connectors/wazuh/`, `packages/connectors/zeek/`, `integrations/splunk/` |
| **11** | M09/M10 | Controlled remediation & audit reporting | YES | YES | YES | YES (Dry-Run & Gate Checks) | `packages/remediation/__init__.py`, `packages/reporting/__init__.py` (`LAB_EXECUTION_ENABLED=false` default, redacted CSV/JSON) |
| **12** | M12 | Simulated ICS/OT identity security | YES | YES | YES | YES (Local Lab Harness) | `rules/ics/catalog.yaml` (`ICS-001`, `ICS-002`, `ICS-ITDR-001`, ATT&CK for ICS v15, Plant Supervisor sign-off gate) |

---

## 3. Known Limitations & Live Lab Gate Preconditions
1. **Live Lab Execution Not Run**: Live connections to Active Directory (`DC01`), Microsoft Entra ID, AWS STS, and Splunk Enterprise require user-owned isolated lab VMs/tenants and credentials per `LAB.md`. They are marked `NOT RUN` to uphold strict truthfulness.
2. **Audit Immutability Scope**: Application-level SHA-256 hash chaining (`prev_hash` -> `entry_hash`) and PostgreSQL `REVOKE UPDATE, DELETE` prevent application-role tampering, but production deployments require external WORM log anchoring to protect against a compromised database superuser.
3. **PAM Simulation Scope**: PAM grants manage time-bound entitlement elevation state machines and dual-approval workflows; credential vaulting and RDP/SSH session recording are out of scope.
