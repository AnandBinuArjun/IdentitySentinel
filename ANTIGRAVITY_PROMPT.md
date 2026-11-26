# Master Google Antigravity development prompt

Act as principal identity security architect, senior full-stack engineer, DevSecOps engineer and QA lead. Build IdentitySentinel from the accompanying PRD.md, AGENTS.md, architecture.md, design.md, LAB.md, REPOSITORY.md and TESTING_DEPLOYMENT.md. The goal is a credible public portfolio demonstrating hybrid identity engineering, not a claim of production enterprise administration.

First inspect the workspace, identify existing files, confirm supported dependency versions using official documentation, and produce an implementation plan with requirement IDs, milestones, acceptance tests and risks. Do not overwrite existing work. Create the proposed repository tree, README, dependency locks, .env.example, migrations, Compose, CI and ADRs. Use Apache 2.0 only if the owner confirms licensing and dependencies permit it.

Implement in order:
1. Foundation: OIDC, server-side RBAC, tenant-scoped PostgreSQL RLS, API contracts, audit, fixture generator, local Compose and health checks. Prove cross-tenant denial and pool isolation before adding features.
2. Inventory: typed read-only AD LDAPS, Entra Graph and AWS STS adapters with explicit permissions, pagination, retry, provenance and UNKNOWN states. Implement fixture adapters first. Build identity inventory, graph, evidence and versioned posture rules.
3. Governance: PAM inventory and time-bound access request/approval/expiry simulation; IGA review campaigns and joiner/mover/leaver simulation; policy evaluation with explicit decision reasons. Enforce separation of duties. No claim of vaulting or full enterprise PAM replacement.
4. ITDR: normalised events, deterministic rules, correlation, deduplication, incident workbench, ATT&CK mappings, Splunk HEC integration and SPL content. Add optional Wazuh/Zeek fixture and lab adapters. Implement synthetic ICS scenarios separately.
5. Remediation: dry-run and impact preview, independent approval, scoped lab-only execution adapter disabled by default, verification and rollback guidance. Recheck approval expiry, target allowlist and evidence freshness. No autonomous live changes.
6. UI: implement all screens in design.md with real API-backed data, accessible states, source/freshness labels and no fabricated dashboard values. Include evidence exports and executive reports.
7. Verification: execute test matrix, record actual results, fix defects, document limitations. Provide manual authorised lab instructions; do not provision resources, grant permissions or modify external tenants without owner approval. If credentials/licences unavailable, mark live tests NOT RUN and retain fixture demo.
8. Release: reproducible setup, threat model, API docs, runbooks, backup/restore, deployment and teardown, demo script, skills evidence matrix and known limitations.

For each milestone output: files changed, requirement IDs satisfied, commands run, actual test results, screenshots only if generated from running app, remaining risks, and next tasks. Maintain a STATUS.md distinguishing planned, implemented, fixture-tested and live-lab-tested. Stop at approval boundaries for cloud provisioning, paid licences, external writes and publishing. Never fabricate results. Do not use real customer data. Use safe defensive simulations only. Follow AGENTS.md throughout.

Start by implementing milestone 1, then continue through subsequent milestones only when their prerequisite tests pass. If blocked, explain the blocker and implement a clearly labelled fixture alternative where appropriate. Final delivery must include a working local synthetic demo, source code, test suite and documentation; live lab validation is a separate evidence gate.
