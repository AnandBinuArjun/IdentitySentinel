# IdentitySentinel — Product requirements v1.0

## Mission and scope
Build a reproducible, read-only-first hybrid identity security platform for authorised lab environments. Demonstrate identity engineering, governance, detection and operational discipline. This is a portfolio project, not a certified PAM/IGA replacement or production-ready enterprise service.

## Personas
Security analyst investigates alerts; identity engineer reviews configurations; access owner approves access; auditor reads evidence; administrator manages connectors but cannot bypass approval controls.

## Functional requirements
| ID | Module | Requirements | Acceptance criteria |
|---|---|---|---|
| M01 | Inventory | Import AD users/groups/computers, Entra users/groups/apps/service principals, AWS roles/users/policies; preserve provider IDs and provenance | Repeated sync is idempotent; pagination and partial failures tested; stale data labelled |
| M02 | Identity graph | Model memberships, role assignments, resource scopes and trust relationships; explain inherited privilege paths | Cycle-safe traversal; every edge has evidence; no cross-tenant traversal |
| M03 | PAM | Inventory privileged accounts, review standing privilege, propose time-limited grants, dual approval, expiry and revocation | Self-approval rejected; expiry worker idempotent; failed revocation alerts; no password vault claims |
| M04 | IGA | Joiner/mover/leaver simulations, access requests, owner assignment, certification campaigns, entitlement review and separation-of-duties rules | Review decisions tracked; overdue items surfaced; simulated offboarding produces evidence and does not alter live accounts |
| M05 | Posture | Assess stale accounts, excessive roles, missing MFA evidence, legacy authentication, risky service principals, privileged groups and Conditional Access coverage | Each rule returns PASS/FAIL/UNKNOWN/ERROR with version and evidence; missing permissions never count as pass |
| M06 | ITDR | Normalise authentication and privilege events; correlate anomalies; create incidents and investigation timelines | Synthetic event replay produces expected alerts; duplicates suppressed; late events handled |
| M07 | Zero Trust | Evaluate identity, resource, device and session signals with deny-by-default policy; preview access decisions | Missing required signal denies or yields explicit unknown; policy version and rationale recorded |
| M08 | SIEM | Export redacted events to Splunk HEC; ship SPL detection content and dashboards; optionally ingest authorised alerts | TLS validation, retry/backoff, dead-letter queue, delivery reconciliation |
| M09 | Response | Evidence collection, containment proposals, impact assessment, approval, dry-run, verification and rollback plan | Live writes disabled by default; no automatic production containment; audit trail covers each transition |
| M10 | Reporting | Identity risk dashboard, access review reports, incident reports, executive summaries and evidence exports | CSV/JSON exports tenant-scoped and redacted; reports distinguish synthetic/live sources |
| M11 | Administration | Connector health, roles, audit, retention, policy versioning and configuration | All privileged operations audited; secrets never returned by API |
| M12 | OT/ICS | Synthetic industrial operator/vendor access scenarios, availability-aware remediation and separate ATT&CK for ICS mappings | No real PLC/SCADA connections; human approval and operational impact documented |

## Nonfunctional requirements
- Tenant isolation enforced at API, database and worker boundaries; OIDC authentication; server-side RBAC; MFA delegated to IdP.
- Read-only connectors by default; separate explicitly enabled lab write adapter. No credential dumping, exploitation or production scans.
- Target lab scale: 10,000 identities, 100,000 entitlement edges and 100,000 events/day; benchmark rather than claim achieved performance.
- Target p95 API latency under 500 ms for paginated local inventory queries at lab scale; document hardware and measured results.
- Accessibility: WCAG 2.2 AA target, keyboard navigation, visible focus, non-colour-only severity indicators.
- Configurable retention; default lab raw events 30 days, derived findings 90 days; audit retention 180 days. Document deletion and backup implications.

## Release gates
MVP: synthetic demo, AD/Entra/AWS read-only adapters, inventory, graph, 10 posture rules, audit and tests. Beta: PAM/IGA simulation, ITDR, Splunk, reports. Portfolio release: live authorised lab evidence, deployment docs, threat model, reproducible test results, known limitations. No production readiness claim without independent review.

## Success evidence
Record actual lab configuration, screenshots, redacted logs, rule tests, access-review decisions, incident timeline, measured performance and a remediation verification report. Track each skill as designed / implemented / fixture-tested / live-lab-tested; never conflate these states.
