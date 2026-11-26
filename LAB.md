# Authorised lab setup and operational exercises

## Preconditions
Use your own isolated tenant/accounts and licensed or evaluation software. Do not connect to employer/customer systems. Confirm current Microsoft licensing, evaluation terms and cloud charges before provisioning. Conditional Access generally requires Entra ID P1; risk-based policies and PIM may require higher licences. Graph access varies by endpoint and licence. Use synthetic mode if unavailable.

## AD DS lab
1. Create an isolated virtual network (e.g. 10.77.0.0/24), no inbound internet access. Use Hyper-V/VirtualBox or equivalent. Create Windows Server evaluation DC01 (10.77.0.10), Windows client WS01, Linux connector host. Allocate resources according to host capacity; snapshot clean VMs.
2. Install AD DS and DNS via Server Manager; create new forest `identitysentinel.test`. Set client DNS to DC01; join WS01 to domain. Create OUs for users, workstations, service accounts and groups. Use fictional identities and separate administrator accounts.
3. Configure LDAPS with a lab CA and trusted certificate; verify certificate chain and hostname. Create dedicated read-only connector account with minimal directory permissions. Do not grant Domain Admin. Configure audit policies for account logon, logon, account management and directory service changes. Forward selected Windows events using an authorised collector.
4. Exercises: create test user, add/remove membership in a fictional privileged group, review GPO and password policy, generate controlled failed logons and successful logon, disable test account, compare inventory snapshots. Use events 4624/4625, 4728/4732/4756, 4768/4769, 4776 where applicable; validate audit policy and event semantics. No credential dumping or attack execution. Restore snapshots after exercises.

## Entra ID lab
1. Create or use a dedicated authorised test tenant; use fictional users/groups, separate admin and emergency access accounts. Protect admin with MFA. Record tenant ID and licence capabilities.
2. Register read-only connector application; configure certificate credential if supported. Request only needed Graph application permissions (e.g. User.Read.All, Group.Read.All, Application.Read.All, AuditLog.Read.All, Policy.Read.All, RoleManagement.Read.Directory as required by endpoints). Verify each permission against official docs; grant admin consent only in lab. Never request broad write permissions for inventory.
3. Query Graph v1.0 users, groups, service principals, directory role assignments, audit logs/sign-ins and Conditional Access policies where available. Follow nextLink only to allowlisted Graph hosts; handle 429 and missing licence/permission as UNKNOWN.
4. Configure a test enterprise app and group assignment. Test MFA and SSO with fictional accounts. If licensed, create report-only Conditional Access policy scoped to test group, exclude emergency accounts, inspect results before any enforcement. Never change default tenant-wide policies. If PIM licensed, demonstrate eligible role activation and expiry using a test role; otherwise simulate and label it.
5. Exercise access review and joiner/mover/leaver workflow; export redacted evidence. Hybrid sync is optional advanced phase: use supported Entra Connect/Cloud Sync only in isolated tenant with scoped test OU, verify prerequisites and avoid syncing privileged accounts. Separate connectors alone are not hybrid synchronisation.

## AWS sandbox
Create budget alerts (not hard spending caps), dedicated read-only role with external ID, least-privilege IAM and CloudTrail access. Use fictional roles and policies. Review wildcard grants, trust policy, MFA evidence and role assumption events. Avoid paid resources unless approved. Tear down resources and revoke connector credentials after lab.

## Splunk and EDR/NDR
Use authorised local Splunk evaluation/developer environment subject to current terms. Create dedicated index `identitysentinel_lab` and HEC token scoped to it; enable TLS and keep token server-side. Use Wazuh lab agent and Zeek/Suricata on owned virtual network if desired; forward redacted events. Never capture third-party traffic. Replay fixtures if tools unavailable.
Example SPL (normalised JSON fields):
```spl
index=identitysentinel_lab sourcetype=identitysentinel:json action=login outcome=failure
| bin _time span=10m
| stats count as failures by _time actor_id provider
| where failures >= 5
```
```spl
index=identitysentinel_lab sourcetype=identitysentinel:json action=privileged_group_add outcome=success
| table _time actor_id target_id provider evidence_id
```
Validate field extraction, event time and thresholds; these are starter rules, not proven production detections. Add failure-then-success correlation, alert deduplication and tuning evidence. Use HEC acknowledgement where supported; otherwise reconcile delivery and index counts.

## Incident exercise and evidence
Generate benign failed logins and a test privileged membership change. Collect events, create alert, identify actor/target, assess scope, propose containment, approve independently, manually revoke test membership or use gated lab adapter, verify state and document root cause and lessons. Record timestamps and screenshots with redaction. For ICS, use synthetic operator/vendor access logs and document availability impact; no live industrial control actions.

## Teardown
Disable connector credentials, remove test app permissions, delete test policies/accounts/resources, stop VMs and remove unneeded logs/snapshots. Confirm no residual charges. Keep only sanitised evidence.
