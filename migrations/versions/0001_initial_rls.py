"""Alembic migration 0001: Create multi-tenant schema and enforce PostgreSQL Row-Level Security."""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0001_initial_rls"
down_revision = None
branch_labels = None
depends_on = None

TENANT_SCOPED_TABLES = [
    "users",
    "role_bindings",
    "connectors",
    "sync_runs",
    "evidence",
    "identities",
    "groups",
    "memberships",
    "entitlements",
    "assignments",
    "graph_edges",
    "findings",
    "events",
    "incidents",
    "incident_events",
    "access_requests",
    "approvals",
    "grants",
    "review_campaigns",
    "review_items",
    "lifecycle_tasks",
    "policies",
    "decisions",
    "remediation_plans",
    "execution_attempts",
    "outbox",
    "audit_events",
]


def upgrade() -> None:
    """Apply PostgreSQL Row-Level Security policies (`ENABLE` + `FORCE`) on all tenant tables."""
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    for table in TENANT_SCOPED_TABLES:
        op.execute(sa.text(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;"))
        op.execute(sa.text(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;"))
        op.execute(
            sa.text(
                f"""
                CREATE POLICY tenant_isolation_policy ON {table}
                AS RESTRICTIVE
                FOR ALL
                TO sentinel_app
                USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
                WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));
                """
            )
        )

    # Enforce append-only permission on audit_events for sentinel_app role
    op.execute(
        sa.text(
            """
            REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_events FROM sentinel_app;
            GRANT SELECT, INSERT ON TABLE audit_events TO sentinel_app;
            """
        )
    )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    for table in TENANT_SCOPED_TABLES:
        op.execute(sa.text(f"DROP POLICY IF EXISTS tenant_isolation_policy ON {table};"))
        op.execute(sa.text(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY;"))
        op.execute(sa.text(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY;"))
