# IdentitySentinel — Portfolio Demo Walkthrough, Interview Checklist & Skills Evidence Matrix

## 1. 10-Minute Live Demo Script (Synthetic Fixture Mode)

### Step 1: Launch Backend & Console
```powershell
# Terminal 1: Start FastAPI backend on port 8000
python -m uvicorn apps.api.main:app --host 127.0.0.1 --port 8000

# Terminal 2: Start Next.js 13-Screen Console on port 3000
cd apps/web
npm.cmd install
npm.cmd run dev
```

### Step 2: Provenance & Read-Only Guardrails (`Overview` & `Integrations`)
- Point out the top **DATA SOURCE PROVENANCE** banner showing:
  - `SYNTHETIC FIXTURE (SAFE DEFAULT)`
  - `READ-ONLY DEFAULT: ACTIVE`
  - `LAB_EXECUTION_ENABLED: false`
- Open **Integrations** to show that every connector stores only an indirect secret reference (`ref://env/AD_LDAPS_BIND_PASSWORD`, `ref://env/ENTRA_CLIENT_CERT_THUMBPRINT`, `ref://env/AWS_ASSUME_ROLE_EXTERNAL_ID`) and that Splunk HEC outbox delivery health tracks delivered, retrying, and dead-letter queue counts.

### Step 3: Hybrid Inventory & Transitive Privilege Paths (`Inventory` & `Identity graph`)
- Open **Inventory** and click `svc.backup.exec@identitysentinel.test` (AD Tier-0 Service Account) to open the detail drawer showing its risk score (`100 / 100`), RC4 Kerberoasting exposure, and unowned orphan status.
- Open **Identity graph** to show the cycle-safe BFS privilege path where `elena.rostova@identitysentinel.test` (Tier-2 Finance Analyst) inherits Tier-0 `SeBackupPrivilege` through nested group membership (`SG-Helpdesk-Nested -> Backup Operators`), along with the accessible tabular edge view.

### Step 4: Evidence-Based Posture & Conditional Access (`Conditional Access`)
- Show that missing provider permissions (`Policy.Read.All` / `AuditLog.Read.All`) or unlicensed Entra tiers evaluate to `UNKNOWN` rather than inflating `PASS` metrics (`ADR 0004`).
- Highlight finding `CA-001` flagging a Conditional Access policy left in `REPORT_ONLY` mode (`enabledForReportingButNotEnforced`) for privileged cloud administrators.

### Step 5: PAM Dual Approval & Separation of Duties (`PAM`)
- Click **+ Propose Time-Limited Tier-0 Grant (60m)** as `usr-secops-01`.
- Attempt to click **Approve** while still acting as `usr-secops-01` — the server blocks self-approval with `HTTP 403 Separation of Duties violation`.
- Switch the sidebar **Actor Principal** to `usr-owner-02` (First Approval -> `reviewed`), then to `usr-owner-03` (Second Independent Approval -> `active` time-limited grant with automatic expiry).

### Step 6: IGA Certification & Non-Destructive JML Simulation (`IGA`)
- Show overdue review items and click **Run Simulated Leaver Offboarding (Dormant Contractor 09)** to generate offboarding evidence (`live_account_modified: false`).

### Step 7: ITDR, ATT&CK for ICS & Controlled Remediation (`ITDR & ICS` & `Remediation`)
- Open **ITDR & ICS** to inspect correlated incidents (`ITDR-001` brute-force then success, `ITDR-002` Event 4728 Domain Admins addition, `ITDR-007` Wazuh EDR + Zeek NDR RC4 lateral movement, and `ICS-ITDR-001` Purdue Level 3.5 -> Level 2 vendor jump mapped to **ATT&CK for ICS v15** `T0886`).
- Open **Remediation**, create a dry-run proposal, approve independently as `usr-owner-02`, run **Execute Safe Dry-Run Verification**, and demonstrate that clicking **Attempt Live Write** is blocked server-side because `LAB_EXECUTION_ENABLED=false`.

### Step 8: Deny-by-Default Zero Trust & Hash-Chained Audit (`Zero Trust` & `Audit`)
- In **Zero Trust**, check **Simulate Missing Device Signal** and click **Evaluate** to prove that missing telemetry yields `UNKNOWN` with `Access Permitted: false`.
- In **Audit**, show the append-only timeline with `[OK] CHAIN_VALID` verifying the SHA-256 `prev_hash -> entry_hash` chain.

---

## 2. Skills Evidence Matrix (`ANTIGRAVITY_PROMPT.md` / `TESTING_DEPLOYMENT.md`)

| Enterprise Identity Security Skill | Designed | Implemented | Fixture-Tested | Live-Lab-Tested | Primary Code & Test Reference |
|---|---|---|---|---|---|
| Active Directory Tier-0 Hygiene, Kerberoasting (`POS-004`) & Event 4624/4625/4728 Analysis | YES | YES | YES | NOT RUN | `packages/connectors/ad/`, `packages/posture/`, `packages/detection/` |
| Entra ID Graph Least-Privilege Scopes, `nextLink` SSRF Guard & CA Report-Only Audit (`CA-001`) | YES | YES | YES | NOT RUN | `packages/connectors/entra/`, `tests/unit/test_m2_inventory_graph_posture.py` |
| AWS IAM Cross-Account STS `ExternalId`, MFA Trust & Wildcard Policy Review (`POS-007`) | YES | YES | YES | NOT RUN | `packages/connectors/aws/`, `infrastructure/terraform/main.tf` |
| Cycle-Safe Identity Graph & Transitive Privilege Path Explanation | YES | YES | YES | NOT RUN | `packages/identity_graph/`, `tests/unit/test_m2_inventory_graph_posture.py` |
| PAM Time-Limited Elevation, Dual Independent Approval & Idempotent Expiry | YES | YES | YES | NOT RUN | `packages/governance/pam/`, `tests/unit/test_m3_pam_iga_zero_trust.py` |
| IGA Certification Campaigns, Toxic Combination SoD (`SOD-FIN-001`) & JML Simulation | YES | YES | YES | NOT RUN | `packages/governance/iga/`, `tests/unit/test_m3_pam_iga_zero_trust.py` |
| Deny-by-Default Zero Trust Context Evaluation with Explicit Unknowns | YES | YES | YES | NOT RUN | `packages/policy/`, `tests/unit/test_m3_pam_iga_zero_trust.py` |
| ITDR Event Normalisation, Deduplication, Late-Arrival Ordering & Risk Scoring | YES | YES | YES | NOT RUN | `packages/detection/`, `tests/unit/test_m4_itdr_siem_ics.py` |
| Splunk HEC Redacted Outbox, Retry/Backoff, DLQ & SPL Detections | YES | YES | YES | NOT RUN | `integrations/splunk/`, `tests/unit/test_m4_itdr_siem_ics.py` |
| Multi-Tenant PostgreSQL Row-Level Security (RLS) & Pool Reuse Isolation | YES | YES | YES | NOT RUN | `migrations/versions/0001_initial_rls.py`, `tests/integration/test_m1_foundation_rls_auth.py` |
| Controlled Remediation with Dry-Run, Target Allowlist, Evidence Freshness & Rollback | YES | YES | YES | NOT RUN | `packages/remediation/`, `tests/unit/test_m5_remediation_and_reporting.py` |
| Simulated ICS/OT Purdue Level 2/3.5 Identity Security & ATT&CK for ICS Mapping | YES | YES | YES | NOT RUN | `rules/ics/catalog.yaml`, `tests/unit/test_m4_itdr_siem_ics.py` |

---

## 3. Known Limitations & What Would Be Needed for Production
1. **External WORM Audit Anchoring**: Application-level SHA-256 hash chaining (`prev_hash` -> `entry_hash`) and PostgreSQL `REVOKE UPDATE, DELETE` detect tampering by application roles, but production compliance requires streaming audit heads to immutable WORM storage (e.g., AWS S3 Object Lock or a dedicated write-once SIEM index) so a compromised database superuser cannot rewrite history.
2. **PAM Credential Vaulting & Session Proxying**: IdentitySentinel implements PAM discovery, standing privilege posture checks, dual-approval request workflows, and automatic grant expiry, but does not store or rotate target account passwords or proxy RDP/SSH sessions.
3. **Live Provider Rate-Limiting & Delta Sync**: While cursor pagination, 429 retry backoff, and DLQ state machines are implemented and fixture-tested, production deployment across 100k+ directory objects requires Microsoft Graph delta queries (`/users/delta`) and distributed Celery worker locks.
4. **Live Lab Evidence Gate (`NOT RUN`)**: Following `AGENTS.md`, no external tenants or paid cloud resources were provisioned automatically. To transition rows from `Fixture-tested` to `Live-lab-tested`, follow [LAB.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/LAB.md) in an isolated user-owned lab environment.
