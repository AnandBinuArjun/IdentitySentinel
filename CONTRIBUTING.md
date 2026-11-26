# Engineering & Contribution Guidelines

**Project**: IdentitySentinel  
**Architecture**: Python 3.12 / FastAPI + Next.js 14 / TypeScript + PostgreSQL 16 (RLS) + Redis / Celery

---

## 1. Engineering Workflow

Every change in IdentitySentinel follows an 8-step discipline:
1. **Inspect** existing contracts, models, and ADRs.
2. **Plan** requirement traceability (`M01`–`M12`, `FND-01`–`FND-03`).
3. **Implement** with strict type annotations and parameterized queries.
4. **Test** across unit, integration, security negative, and E2E suites.
5. **Review** against STRIDE threat boundaries and `AGENTS.md`.
6. **Resolve** all identified defects before proceeding.
7. **Document** ADRs, API contracts, and runbooks.
8. **Report** actual test outcomes in [STATUS.md](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/STATUS.md) without conflating `Fixture-tested` and `Live-lab-tested` states.

---

## 2. Mandatory Coding & Security Standards

- **Parameterized Queries Only**: Use SQLAlchemy 2.0 typed expressions (`select(...)`, bound parameters). Raw string-interpolated SQL is forbidden.
- **Tenant Isolation**: Every tenant-owned model must inherit `TenantScopedMixin` ([apps/api/models.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/apps/api/models.py)) and be listed in `TENANT_SCOPED_TABLES` inside [0001_initial_rls.py](file:///c:/Users/Arun%20G/Downloads/IdentitySentinel/migrations/versions/0001_initial_rls.py).
- **Evidence-Based Posture (`PASS`/`FAIL`/`UNKNOWN`/`ERROR`)**: Never return `PASS` when a provider permission or evaluation licence is missing; return `UNKNOWN` with an explicit remediation hint.
- **Deny-by-Default Zero Trust**: Missing context signals (`mfa_verified`, `device_compliant`, `session_risk_level`, `network_zone`) must deny access and return `UNKNOWN` or `DENY`.
- **Accessibility (WCAG 2.2 AA)**: Every UI badge must pair colour with an explicit text/symbol indicator (`[!] CRITICAL`, `[?] UNKNOWN`, `[OK] PASS`), maintain visible `:focus-visible` outlines, and provide tabular alternatives for graph views.

---

## 3. Running Verification Checks

```powershell
# Run full 24-test verification matrix (Unit, Integration, Security, Live-Lab Harness & E2E)
python -m pytest -v

# Run individual test suites
python -m pytest tests/unit -v
python -m pytest tests/integration -v
python -m pytest tests/security -v
python -m pytest tests/e2e -v
```
