# IdentitySentinel — Splunk Enterprise / Cloud Starter Detection Pack (SPL)
# Index: identitysentinel_lab | Sourcetype: identitysentinel:json
# Note: These are validated lab detection searches; threshold tuning in target environments is required.

## 1. Brute-Force Authentication Followed by Success (ATT&CK T1110 / T1078)
```spl
index=identitysentinel_lab sourcetype=identitysentinel:json action=login
| bin _time span=15m
| stats count(eval(outcome="failure")) as failures,
        count(eval(outcome="success")) as successes,
        values(ip_address) as src_ips,
        values(auth_protocol) as protocols
        by _time tenant_id provider actor_id target_id
| where failures >= 5 AND successes >= 1
| eval rule_id="ITDR-001", severity="high", mitre_technique="T1110/T1078"
| table _time tenant_id rule_id severity provider actor_id target_id failures successes src_ips protocols
```

## 2. Direct Tier-0 Privileged Group Membership Addition (ATT&CK T1098)
```spl
index=identitysentinel_lab sourcetype=identitysentinel:json action=privileged_group_add outcome=success
| eval rule_id="ITDR-002", severity="critical", mitre_technique="T1098"
| table _time tenant_id rule_id severity provider actor_id target_id ip_address provider_event_id
```

## 3. Entra ID Application Client Secret Persistence & Conditional Access Weakening (ATT&CK T1098.001 / T1556)
```spl
index=identitysentinel_lab sourcetype=identitysentinel:json provider=entra
  (action=app_credential_added OR action=conditional_access_policy_weakened) outcome=success
| eval rule_id=if(action="app_credential_added", "ITDR-003", "ITDR-004"),
       severity=if(action="app_credential_added", "critical", "high")
| table _time tenant_id rule_id severity action actor_id target_id ip_address provider_event_id
```

## 4. AWS Cross-Account Role Assumption Without MFA / ExternalId (ATT&CK T1078.004)
```spl
index=identitysentinel_lab sourcetype=identitysentinel:json provider=aws action=sts_assume_role_no_mfa outcome=success
| eval rule_id="ITDR-006", severity="critical", mitre_technique="T1078.004"
| table _time tenant_id rule_id severity actor_id target_id ip_address provider_event_id
```

## 5. OT/ICS Purdue Level 3.5 to Level 2 Unapproved Maintenance Jump (ATT&CK for ICS T0886 / T0859)
```spl
index=identitysentinel_lab sourcetype=identitysentinel:json provider=ics action=ot_unapproved_maintenance_jump outcome=success
| eval rule_id="ICS-ITDR-001", severity="critical", mitre_framework="ATT&CK_FOR_ICS_v15", mitre_technique="T0886"
| table _time tenant_id rule_id severity actor_id target_id ip_address provider_event_id
```

## 6. Delivery Reconciliation Audit Search
```spl
index=identitysentinel_lab sourcetype=identitysentinel:json
| stats dc(provider_event_id) as distinct_indexed_events, count as total_raw_events by tenant_id provider source_mode
```
