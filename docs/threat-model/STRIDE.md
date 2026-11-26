# IdentitySentinel — STRIDE Threat Model & Trust Boundaries

## 1. System Trust Boundaries
1. **External Identity Providers & Lab Network Boundary**: Active Directory (`ldaps://dc01.identitysentinel.test:636`), Microsoft Entra ID (`https://graph.microsoft.com/v1.0`), AWS IAM/CloudTrail (`https://sts.amazonaws.com`), Wazuh EDR, and Zeek NDR. All data ingested across this boundary is treated as **untrusted provider input**.
2. **Application & API Boundary**: FastAPI (`/api/v1`) authenticating OIDC JWTs and enforcing server-side RBAC and Separation of Duties (SoD) before binding tenant context.
3. **Multi-Tenant Database Boundary**: PostgreSQL 16 with `ENABLE` + `FORCE ROW LEVEL SECURITY` (`tenant_isolation_policy`) running under the non-superuser role `sentinel_app`.
4. **Disabled-by-Default Remediation Boundary**: Controlled execution adapter gated by `LAB_EXECUTION_ENABLED=false`, `LAB_TARGET_ALLOWLIST`, independent dual approval, approval expiry, and evidence freshness checks.

---

## 2. STRIDE Threat Analysis & Verified Controls

| Threat Category | Concrete Attack Scenario | Implemented Mitigation | Verification Test |
|---|---|---|---|
| **S — Spoofing** | Attacker crafts forged JWT with `"alg": "none"`, expired `exp`, wrong `iss`/`aud`, or unknown JWKS `kid`. | `verify_oidc_token` rejects `"none"` alg, enforces `iss`, `aud`, `exp`, `nbf`, and validates `kid` against JWKS store. | `test_oidc_token_validation_and_jwks_rotation` |
| **T — Tampering** | Malicious insider modifies historical `audit_events` rows to hide unauthorized privilege changes. | PostgreSQL `REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM sentinel_app` + SHA-256 cryptographic hash chaining (`prev_hash` -> `entry_hash`). | `test_append_only_audit_hash_chain_and_redaction` |
| **R — Repudiation** | Operator requests and self-approves a Tier-0 PAM grant or live remediation without independent review. | Strict server-side Separation of Duties (`approver_id != requester_id`) across PAM and Remediation; every decision recorded in hash-chained audit log. | `test_pam_self_approval_rejected_and_dual_approval_enforced` |
| **I — Information Disclosure (Cross-Tenant IDOR & Secret Leakage)** | Tenant B user queries `/api/v1/identities/{tenant_a_id}` or inspects connector config for plaintext passwords/tokens. | PostgreSQL RLS + ORM session guards return HTTP `404 Not Found` for cross-tenant IDs; connectors accept only `ref://env/...` or `ref://vault/...` URIs; `redact_dict` strips sensitive fields. | `test_cross_tenant_idor_returns_404`, `test_multi_tenant_rls_isolation_and_pool_reuse` |
| **D — Denial of Service (Graph Cycles & OT Lockout)** | Circular AD nested groups cause infinite graph recursion; automated remediation locks out a 24x7 ICS/OT HMI operator account. | `IdentityGraphEngine` tracks per-branch visited sets and terminates cycles cleanly; ICS/OT domain blocks automated lockout and requires `plant_supervisor_signoff=True`. | `test_identity_graph_cycle_safety_and_cross_tenant_rejection`, `test_ics_ot_remediation_requires_plant_supervisor_signoff` |
| **E — Elevation of Privilege & SSRF** | Admin registers connector pointing to `https://169.254.169.254/latest/meta-data/` or Graph `@odata.nextLink` redirects to an attacker host; missing Graph permissions falsely report `PASS`. | `validate_connector_endpoint` enforces scheme (`ldaps`/`https`) and host allowlist; missing scopes/licences return `UNKNOWN` (never `PASS`); Zero Trust engine is deny-by-default. | `test_connector_read_only_ssrf_and_secret_ref_guardrails`, `test_api_connector_ssrf_raw_secret_and_kill_switch_enforcement` |

---

## 3. Residual Risks & Production Gap Analysis
- **Database Superuser Immunity**: As noted in `architecture.md` and ADR 0005, application-level SHA-256 hash chaining detects row modifications made through the application or standard DB roles, but a malicious host root user or PostgreSQL superuser could recompute the chain unless audit heads are anchored to external WORM storage (e.g., AWS S3 Object Lock or external SIEM index).
- **No Password Vaulting**: IdentitySentinel models PAM discovery, standing privilege review, time-bound approval workflows, and expiry workers, but is not a cryptographic credential vault or session proxy (e.g., CyberArk / BeyondTrust).
- **Starter Detection Thresholds**: ITDR and SPL rules use lab-tuned thresholds (e.g., 5 failed logins in 15 minutes) that require baseline tuning against enterprise authentication volumes prior to production SOC deployment.
