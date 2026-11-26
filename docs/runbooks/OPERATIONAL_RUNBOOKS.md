# Operational Runbooks: Incident Response, Backup/Restore Drill & Lab Teardown

## Runbook 1: Identity Compromise & Tier-0 Escalation Response (`ITDR-002`)
1. **Triage & Fact Verification**:
   - Open the **ITDR & ICS** screen in the IdentitySentinel console or query `/api/v1/incidents`.
   - Inspect **Observed Telemetry Facts** (e.g., Windows Security Event `4728` showing `svc.backup.exec` adding `elena.rostova` to `Domain Admins`) separately from **Analytical Inference**.
2. **Scope Assessment**:
   - Open the **Identity graph** screen (`/api/v1/graph`) to inspect all transitive privilege paths and `evidence_id` references for the affected principal.
3. **Containment Proposal & Dry-Run Preview**:
   - Create a controlled remediation proposal (`POST /api/v1/remediations`) with `action_type: remove_group_member`.
   - Verify the generated dry-run impact preview and rollback command template.
4. **Independent Approval (Separation of Duties)**:
   - An independent `access_owner` (`approver_id != requester_id`) reviews the evidence and approves (`POST /api/v1/remediations/{id}/approve`).
   - For `ics_ot` domain proposals, contact the Plant Control Room Supervisor and record `plant_supervisor_signoff: true`.
5. **Verification & Rollback**:
   - Execute dry-run verification (`dry_run: true`). In an explicitly enabled lab (`LAB_EXECUTION_ENABLED=true`), verify target host allowlist and evidence freshness (`<= 30m`) before execution.

---

## Runbook 2: Encrypted Backup, Retention & Restore Drill
- **RPO Target**: 15 minutes (continuous WAL archiving in PostgreSQL lab deployment).
- **RTO Target**: 30 minutes (measured local Compose schema + fixture restore time: `< 15 seconds`).
- **Retention Defaults**:
  - Raw Normalized Events: `30 days` (`EVENT_RETENTION_DAYS=30`)
  - Derived Posture Findings: `90 days` (`FINDING_RETENTION_DAYS=90`)
  - Append-Only Audit Trail: `180 days` (`AUDIT_RETENTION_DAYS=180`)
- **Backup & Restore Verification Procedure**:
  1. Export tenant snapshot via ` pg_dump -U sentinel_migrator -Fc identitysentinel > backup.dump`.
  2. Restore into isolated verification database and execute `GET /api/v1/audit?verify_chain=true`.
  3. Confirm `chain_integrity.valid == true` and compare `head_hash` against pre-backup audit head.

---

## Runbook 3: Authorised Lab Teardown & Cost Hygiene (`LAB.md`)
> **Approval Boundary**: Never provision paid cloud resources or alter external tenants without explicit owner approval.
1. Activate the tenant **Connector Kill Switch** (`POST /api/v1/settings` with `connector_kill_switch: true`).
2. Revoke read-only lab connector credentials (disable AD LDAPS bind service account, remove Entra test app registration permissions, and delete AWS read-only IAM role).
3. Stop local virtual machines (`DC01`, `WS01`) and revert to clean baseline snapshots.
4. Run `make compose-down` (`docker compose down -v`) to destroy local containers and ephemeral volumes.
5. Verify AWS Billing & Cost Management dashboard to confirm zero active paid resources or residual charges.
