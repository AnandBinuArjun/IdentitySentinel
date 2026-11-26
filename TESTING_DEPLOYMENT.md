# Testing, deployment and delivery

## Test matrix
- Unit: rule statuses, risk calculation, policy deny defaults, graph cycles, event normalisation, expiry logic.
- Integration: PostgreSQL RLS across two tenants, transaction pool reuse, worker scope, migrations, provider pagination/429/403/timeout, HEC retries and dead-letter handling.
- Security: IDOR, role escalation, self-approval, expired approval, replay, injection, SSRF (including redirects and private IPs except explicit lab allowlist), XSS, CSRF, token validation, secret leakage, audit integrity and backup restore.
- E2E: inventory → finding → incident → proposal → approval → dry-run → verification; access review and simulated leaver; connector outage; keyboard navigation.
- Live lab: read-only AD/Entra/AWS sync, compare source counts, test benign events, verify Splunk search results, document actual coverage. Keep fixtures separate.
- CI: Ruff, mypy, pytest, ESLint, TypeScript, Vitest, Playwright, dependency audit, Gitleaks, Bandit/Semgrep, Trivy, Checkov. Run OWASP ZAP baseline only against owned local test deployment. Publish actual results, not invented pass counts.

## Deployment
Local Compose: reverse proxy, web, API, worker, scheduler, PostgreSQL, Redis, optional local IdP. Bind management services to localhost/private network; use health checks, non-root containers, resource limits, persistent encrypted volumes where supported. Separate dev/test/lab config. Run migrations as dedicated role before API startup. Use HTTPS and firewall allowlists. Host connectors near AD lab; no public directory exposure. Optional cloud demo uses synthetic fixtures only; never expose lab credentials or real identity data. Terraform plan reviewed before apply; no automatic paid provisioning.

## Environment contract
Provide `.env.example` with placeholders only: APP_ENV, DATABASE_URL, REDIS_URL, OIDC_ISSUER, OIDC_AUDIENCE, OIDC_JWKS_URL, APP_BASE_URL, ALLOWED_ORIGINS, SECRET_PROVIDER, LAB_EXECUTION_ENABLED=false, LAB_TARGET_ALLOWLIST, SPLUNK_HEC_URL, SPLUNK_HEC_TOKEN_REF, EVENT_RETENTION_DAYS=30. Provider secrets referenced by ID, not stored in database. Fail closed if required config absent.

## Delivery phases (indicative, not promises)
1. Foundation: repo, ADRs, auth/RLS, fixtures, Compose, CI.
2. Inventory: connector interfaces, AD/Entra/AWS read-only adapters, graph and posture checks.
3. Governance: PAM requests/expiry simulation, IGA campaigns, policy engine and audit.
4. Detection: event pipeline, ITDR, Splunk, incident workbench and EDR/NDR lab adapters.
5. Lab verification: actual authorised setup, evidence, controlled exercises, optional gated write adapter.
6. Release: threat model, test report, accessibility, performance benchmark, backup/restore, demo video, known limitations.

## Interview evidence checklist
AD domain/GPO screenshots; Entra app permissions and Conditional Access report-only results; access review and privilege expiry; SPL rule and tuning rationale; identity incident report; ATT&CK mapping; risk report; architecture decision log; test evidence. Clearly label fixture vs live lab. Explain trade-offs, failures and what would be needed for production.
