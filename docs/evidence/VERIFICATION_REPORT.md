# Verification Evidence & Skills Matrix

## 1. Automated Verification Run Summary
- **Execution Command**: `python -m pytest -v`
- **Platform**: Python 3.12.10 (`pytest 9.2.0`)
- **Result**: `24 passed in 4.62s` (0 failures, 0 errors, 0 skipped)

| Suite | Test Case | Requirement Verified | Outcome |
|---|---|---|---|
| `tests/integration/test_m1_foundation_rls_auth.py` | `test_oidc_token_validation_and_jwks_rotation` | FND-01: OIDC `iss`/`aud`/`exp`/`nbf` & JWKS `kid` rotation | PASSED |
| `tests/integration/test_m1_foundation_rls_auth.py` | `test_multi_tenant_rls_isolation_and_pool_reuse` | FND-02: Tenant RLS isolation & connection pool reuse safety | PASSED |
| `tests/integration/test_m1_foundation_rls_auth.py` | `test_append_only_audit_hash_chain_and_redaction` | FND-03: SHA-256 audit hash chain tamper detection & secret redaction | PASSED |
| `tests/integration/test_m8_live_lab_harness.py` | `test_authorised_lab_harness_end_to_end_reconciliation` | Live-Lab Gate: AD LDAPS, Entra Graph `nextLink`, AWS STS `ExternalId`, 13/13 Splunk HEC reconciliation | PASSED |
| `tests/unit/test_m2_inventory_graph_posture.py` | `test_connector_read_only_ssrf_and_secret_ref_guardrails` | M01/M11: LDAPS/HTTPS scheme check, SSRF block, `ref://` secret URIs, AWS `ExternalId` | PASSED |
| `tests/unit/test_m2_inventory_graph_posture.py` | `test_connector_cursor_pagination_and_missing_permission_unknown_semantics` | M01/M05: Cursor pagination & missing scope/licence -> `UNKNOWN` (never `PASS`) | PASSED |
| `tests/unit/test_m2_inventory_graph_posture.py` | `test_identity_graph_cycle_safety_and_cross_tenant_rejection` | M02: Cycle-safe BFS privilege path discovery & per-edge `evidence_id` | PASSED |
| `tests/unit/test_m2_inventory_graph_posture.py` | `test_full_posture_rule_coverage_across_ad_entra_aws_ics` | M05/M12: All 13 posture, Conditional Access, PAM, IGA, and ICS rules | PASSED |
| `tests/unit/test_m3_pam_iga_zero_trust.py` | `test_pam_self_approval_rejected_and_dual_approval_enforced` | M03: Self-approval blocked; 2 independent approvers required | PASSED |
| `tests/unit/test_m3_pam_iga_zero_trust.py` | `test_pam_expiry_worker_idempotency_and_revocation_failure_alert` | M03: Idempotent expiry worker & revocation failure alerting | PASSED |
| `tests/unit/test_m3_pam_iga_zero_trust.py` | `test_iga_sod_detection_and_safe_jml_simulation` | M04: Toxic role SoD detection (`SOD-FIN-001`) & safe JML simulation | PASSED |
| `tests/unit/test_m3_pam_iga_zero_trust.py` | `test_zero_trust_deny_by_default_and_missing_signals` | M07: Deny-by-default Zero Trust; missing signal yields `UNKNOWN` deny | PASSED |
| `tests/unit/test_m4_itdr_siem_ics.py` | `test_itdr_event_replay_deduplication_late_events_and_ics_mapping` | M06/M12: Event replay, deduplication, late arrivals, ATT&CK Enterprise & ICS | PASSED |
| `tests/unit/test_m4_itdr_siem_ics.py` | `test_risk_score_calculation_and_explicit_unknown_factors` | M06/M10: Deterministic 0–100 risk scoring + explicit `unknown_factors` | PASSED |
| `tests/unit/test_m4_itdr_siem_ics.py` | `test_splunk_hec_tls_redaction_retry_and_dead_letter_queue` | M08: Splunk HEC TLS enforcement, redaction, exponential backoff, DLQ | PASSED |
| `tests/unit/test_m5_remediation_and_reporting.py` | `test_remediation_disabled_by_default_sod_and_gate_rechecks` | M09: `LAB_EXECUTION_ENABLED=false` block, SoD, expiry, allowlist, evidence freshness | PASSED |
| `tests/unit/test_m5_remediation_and_reporting.py` | `test_ics_ot_remediation_requires_plant_supervisor_signoff` | M09/M12: ICS/OT availability impact & Plant Operations Supervisor gate | PASSED |
| `tests/unit/test_m5_remediation_and_reporting.py` | `test_reporting_provenance_and_redacted_exports` | M10: Synthetic vs live provenance labels & redacted CSV/JSON exports | PASSED |
| `tests/security/test_m7_security_matrix.py` | `test_cross_tenant_idor_returns_404` | Security: Cross-tenant IDOR lookup returns `404 Not Found` | PASSED |
| `tests/security/test_m7_security_matrix.py` | `test_rbac_role_escalation_and_auditor_read_only_enforcement` | Security: Server-side RBAC denies unauthorized persona mutations (`403`) | PASSED |
| `tests/security/test_m7_security_matrix.py` | `test_api_connector_ssrf_raw_secret_and_kill_switch_enforcement` | Security: API blocks SSRF (`169.254.169.254`), raw secrets, and honors kill switch | PASSED |
| `tests/security/test_m7_security_matrix.py` | `test_encrypted_backup_and_restore_drill_preserves_audit_hash_chain` | Security/Recovery: Physical backup & restore drill preserves SHA-256 audit chain integrity | PASSED |
| `tests/e2e/test_m7_e2e_workflows_and_benchmark.py` | `test_e2e_incident_to_remediation_pam_iga_and_audit_verification` | E2E: Full incident -> remediation -> PAM -> IGA -> Zero Trust -> Audit chain | PASSED |
| `tests/e2e/test_m7_e2e_workflows_and_benchmark.py` | `test_lab_scale_pagination_and_graph_benchmark` | Performance: 10,000-identity pagination & 1,000-edge graph traversal `< 500ms` | PASSED |
