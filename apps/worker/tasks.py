"""Celery / background worker tasks for tenant-scoped sync, ITDR detection, PAM expiry, and Splunk HEC outbox."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select

from apps.api.audit import record_audit_event
from apps.api.database import get_session_factory, init_db_sync, set_current_tenant_id
from apps.api.models import GrantModel, OutboxEventModel
from apps.api.services import DEFAULT_DEMO_TENANT_ID, execute_tenant_sync
from packages.detection import SplunkHecExporter


async def run_pam_grant_expiry_task(tenant_id: str, now: datetime | None = None) -> dict[str, Any]:
    """Tenant-scoped worker task: idempotently expires time-limited PAM grants."""
    current_time = now or datetime.now(timezone.utc)
    token = set_current_tenant_id(tenant_id)
    factory = get_session_factory()
    expired_ids: list[str] = []

    try:
        async with factory() as session:
            res = await session.execute(
                select(GrantModel).where(
                    GrantModel.tenant_id == tenant_id,
                    GrantModel.state == "active",
                )
            )
            active_grants = list(res.scalars().all())
            for g in active_grants:
                exp = g.expires_at
                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=timezone.utc)
                if current_time >= exp:
                    g.state = "expired"
                    g.revoked_at = current_time
                    expired_ids.append(g.id)
                    await record_audit_event(
                        session,
                        tenant_id=tenant_id,
                        actor_id="worker:pam-expiry",
                        actor_role="system_worker",
                        action="pam.grant.expired",
                        target_type="grant",
                        target_id=g.id,
                        outcome="success",
                        detail={"entitlement_name": g.entitlement_name},
                    )
            await session.commit()
    finally:
        set_current_tenant_id(None)

    return {"tenant_id": tenant_id, "expired_grant_ids": expired_ids}


async def run_splunk_outbox_flush_task(
    tenant_id: str, simulate_http_status: int = 200
) -> dict[str, Any]:
    """Tenant-scoped worker task: flushes pending/retrying Splunk HEC outbox events with DLQ handling."""
    set_current_tenant_id(tenant_id)
    factory = get_session_factory()
    exporter = SplunkHecExporter()
    delivered = 0
    retrying = 0
    dead_letter = 0

    try:
        async with factory() as session:
            res = await session.execute(
                select(OutboxEventModel).where(
                    OutboxEventModel.tenant_id == tenant_id,
                    OutboxEventModel.status.in_(["pending", "retrying"]),
                )
            )
            items = list(res.scalars().all())
            for item in items:
                outcome = exporter.process_outbox_item(
                    event_id=item.event_id,
                    current_attempts=item.attempts,
                    simulate_http_status=simulate_http_status,
                )
                item.status = outcome["status"]
                item.attempts = outcome["attempts"]
                item.last_error = outcome["last_error"]
                if item.status == "delivered":
                    delivered += 1
                elif item.status == "retrying":
                    retrying += 1
                elif item.status == "dead_letter":
                    dead_letter += 1
            await session.commit()
    finally:
        set_current_tenant_id(None)

    return {
        "tenant_id": tenant_id,
        "delivered": delivered,
        "retrying": retrying,
        "dead_letter": dead_letter,
    }


if __name__ == "__main__":
    init_db_sync()
    print(f"IdentitySentinel Worker ready for tenant {DEFAULT_DEMO_TENANT_ID}")
