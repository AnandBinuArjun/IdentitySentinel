# ADR 0002: Multi-Tenant Isolation with PostgreSQL Row-Level Security (RLS)

- **Status**: Accepted
- **Date**: 2026-11-26

## Context
IdentitySentinel manages sensitive identity graphs, posture findings, and security incidents across multiple isolated tenants. Application-only filtering (`WHERE tenant_id = ...`) is vulnerable to developer omission, while shared database connection pools risk leaking tenant context across consecutive requests if session variables persist.

## Decision
1. **Mandatory `tenant_id` & Composite Foreign Keys**: Every tenant-owned table includes `tenant_id UUID NOT NULL` and enforces tenant-scoped uniqueness and foreign keys.
2. **PostgreSQL `ENABLE` + `FORCE ROW LEVEL SECURITY`**: Every tenant-owned table enables and forces RLS with a restrictive policy:
   ```sql
   USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
   WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
   ```
3. **Non-Superuser App Role**: Migrations run under `sentinel_migrator`, while the API and Celery workers connect as `sentinel_app` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT`), ensuring RLS cannot be bypassed.
4. **Transaction-Local Context & Pool Safety**: Tenant context is bound per transaction (`SET LOCAL app.current_tenant_id = ...`) and enforced at the SQLAlchemy ORM query/flush interception layer so that connection pool check-ins/check-outs never retain stale tenant state. Cross-tenant resource lookups return HTTP `404 Not Found` to prevent IDOR enumeration.

## Consequences
- Defense-in-depth isolation across both database and ORM boundaries.
- Verified protection against connection-pool contamination between concurrent tenant requests and background worker tasks.
