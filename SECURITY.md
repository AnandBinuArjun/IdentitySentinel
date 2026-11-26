# Security Policy & Responsible Operations Contract

**Project**: IdentitySentinel  
**Classification**: Read-Only-First Hybrid Identity Security & Governance Portfolio Platform  
**Status**: Active Guardrails Enforced (`LAB_EXECUTION_ENABLED=false` by default)

---

## 1. Operational Safety Principles

IdentitySentinel interacts with Tier-0 identity control-plane concepts (Active Directory Domain Services, Microsoft Entra ID, AWS IAM, and Industrial Control System / OT zones). Every contributor, operator, and automated agent must adhere to the following non-negotiable rules:

1. **Authorised Lab Environments Only**:
   - Connect only to isolated, explicitly authorised lab virtual machines or dedicated evaluation tenants owned by you (`identitysentinel.test`, dedicated Entra evaluation tenant, or isolated AWS sandbox).
   - **Never** connect to employer, customer, or third-party production directories.
2. **Read-Only Default Architecture**:
   - All discovery and telemetry connectors (`ad`, `entra`, `aws`, `wazuh`, `zeek`, `fixtures`) enforce read-only operations (`discover`, `entitlements`, `events`, `health`).
   - Any write permission scope (such as `Directory.ReadWrite.All` in Entra Graph) is automatically rejected at connector registration.
3. **Multi-Gated Controlled Remediation**:
   - Live remediation execution is disabled by default (`LAB_EXECUTION_ENABLED=false`).
   - Even in an authorised lab, execution is blocked unless:
     - A dry-run impact preview and rollback command template have been generated.
     - An independent approver (`approver_id != requester_id`) has approved the proposal within `APPROVAL_EXPIRY_MINUTES` (60m).
     - The target host is explicitly listed in `LAB_TARGET_ALLOWLIST`.
     - Supporting evidence is fresher than `EVIDENCE_MAX_AGE_MINUTES` (30m).
     - For `ics_ot` domain proposals, explicit `plant_supervisor_signoff=true` is recorded.
4. **Zero Raw Secret Storage**:
   - Never commit `.env` files, private keys (`.pem`, `.key`, `.pfx`, `.p12`), LDIF directory exports, or bearer tokens.
   - All connector configurations store only indirect secret references (`ref://env/...` or `ref://vault/...`).
   - All audit events, SIEM outbox payloads, and CSV/JSON exports pass through recursive secret redaction (`redact_dict`).

---

## 2. Enforced Technical Security Controls

| Control Area | Implementation | Source Reference |
|---|---|---|
| **Authentication** | RFC 7519 OIDC JWT validation (`iss`, `aud`, `exp`, `nbf`, `"none"` algorithm rejection, JWKS `kid` rotation) | [apps/api/auth.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/apps/api/auth.py) |
| **Authorization (RBAC)** | Server-side permission enforcement across 5 personas (`security_analyst`, `identity_engineer`, `access_owner`, `auditor`, `administrator`) | [apps/api/auth.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/apps/api/auth.py) |
| **Separation of Duties (SoD)** | Server-side rejection (`403 Forbidden`) of self-approval on PAM requests and remediation proposals; dual distinct approvers for PAM | [packages/governance/pam/__init__.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/packages/governance/pam/__init__.py) |
| **Multi-Tenant Isolation** | PostgreSQL `ENABLE` + `FORCE ROW LEVEL SECURITY` (`tenant_isolation_policy`) + transaction-local `app.current_tenant_id` + ORM guards | [migrations/versions/0001_initial_rls.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/migrations/versions/0001_initial_rls.py), [apps/api/database.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/apps/api/database.py) |
| **SSRF & Transport Hardening** | Mandatory `ldaps://` or `https://` schemes, host allowlist enforcement, and Entra `@odata.nextLink` host verification | [packages/connectors/base.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/packages/connectors/base.py) |
| **Tamper-Evident Audit Log** | Append-only `audit_events` (`REVOKE UPDATE, DELETE`) with SHA-256 hash chaining (`prev_hash` -> `entry_hash`) | [apps/api/audit.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/apps/api/audit.py) |

---

## 3. Reporting a Security Defect

If you discover a security defect, cross-tenant bypass, or SSRF vector in this repository:
1. Document the reproduction steps and affected endpoint or module.
2. Add a negative regression test under [tests/security/test_m7_security_matrix.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/tests/security/test_m7_security_matrix.py).
3. Verify the fix by running `python -m pytest tests/security -v`.
