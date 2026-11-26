# Repository structure
```text
IdentitySentinel/
  README.md
  PRD.md
  AGENTS.md
  architecture.md
  design.md
  LAB.md
  TESTING_DEPLOYMENT.md
  ANTIGRAVITY_PROMPT.md
  .env.example
  .gitignore
  LICENSE
  compose.yaml
  Makefile
  pyproject.toml
  apps/
    web/                  # Next.js routes, components, API client
    api/                  # FastAPI routers, auth, services, repositories
    worker/               # sync, detection, expiry, outbox tasks
  packages/
    contracts/            # provider and event schemas
    connectors/{ad,entra,aws,fixtures,wazuh,zeek}/
    identity_graph/
    posture/
    governance/{pam,iga}/
    detection/
    policy/
    remediation/
    reporting/
  migrations/
  rules/{posture,itdr,ics}/
  integrations/splunk/{searches,dashboards,field_extractions}/
  infrastructure/{compose,terraform,lab}/
  fixtures/{ad,entra,aws,events}/
  tests/{unit,integration,e2e,security}/
  docs/{adr,threat-model,runbooks,evidence,api}/
  .github/workflows/
```
This is the intended source tree, not an implemented application. Keep generated evidence sanitised; do not commit secrets or live directory exports.
