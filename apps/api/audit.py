"""Append-only audit logging with SHA-256 hash chaining and automatic secret redaction."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from apps.api.models import AuditEventModel, utcnow

SENSITIVE_KEYS = {
    "password",
    "secret",
    "token",
    "private_key",
    "client_secret",
    "access_key",
    "hec_token",
    "authorization",
    "cookie",
}


def redact_dict(data: dict[str, Any]) -> dict[str, Any]:
    """Recursively redact sensitive keys from dictionaries before persisting or exporting."""
    cleaned: dict[str, Any] = {}
    for k, v in data.items():
        key_lower = k.lower()
        if any(s in key_lower for s in SENSITIVE_KEYS) and not key_lower.endswith("_ref"):
            cleaned[k] = "[REDACTED]"
        elif isinstance(v, dict):
            cleaned[k] = redact_dict(v)
        elif isinstance(v, list):
            cleaned[k] = [redact_dict(item) if isinstance(item, dict) else item for item in v]
        else:
            cleaned[k] = v
    return cleaned


def compute_audit_hash(
    *,
    tenant_id: str,
    sequence_no: int,
    actor_id: str,
    action: str,
    target_type: str,
    target_id: str,
    outcome: str,
    prev_hash: str,
    detail: dict[str, Any],
) -> str:
    canonical_detail = json.dumps(detail, sort_keys=True, separators=(",", ":"))
    payload = (
        f"{tenant_id}|{sequence_no}|{actor_id}|{action}|"
        f"{target_type}|{target_id}|{outcome}|{prev_hash}|{canonical_detail}"
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


async def record_audit_event(
    session: AsyncSession,
    *,
    tenant_id: str,
    actor_id: str,
    actor_role: str,
    action: str,
    target_type: str,
    target_id: str,
    outcome: str,
    request_id: str = "req-internal",
    detail: dict[str, Any] | None = None,
) -> AuditEventModel:
    """Append a tamper-evident audit event chained to the tenant's previous entry hash."""
    redacted_detail = redact_dict(detail or {})

    stmt = (
        select(AuditEventModel)
        .where(AuditEventModel.tenant_id == tenant_id)
        .order_by(AuditEventModel.sequence_no.desc())
        .limit(1)
    )
    res = await session.execute(stmt)
    last_event = res.scalar_one_or_none()

    if last_event is None:
        sequence_no = 1
        prev_hash = "GENESIS"
    else:
        sequence_no = last_event.sequence_no + 1
        prev_hash = last_event.entry_hash

    entry_hash = compute_audit_hash(
        tenant_id=tenant_id,
        sequence_no=sequence_no,
        actor_id=actor_id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        outcome=outcome,
        prev_hash=prev_hash,
        detail=redacted_detail,
    )

    event_row = AuditEventModel(
        tenant_id=tenant_id,
        sequence_no=sequence_no,
        actor_id=actor_id,
        actor_role=actor_role,
        action=action,
        target_type=target_type,
        target_id=target_id,
        outcome=outcome,
        request_id=request_id,
        detail=redacted_detail,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        created_at=utcnow(),
    )
    session.add(event_row)
    await session.flush()
    return event_row


async def verify_audit_chain(session: AsyncSession, tenant_id: str) -> dict[str, Any]:
    """Verify the cryptographic hash chain of all audit events for a tenant."""
    stmt = (
        select(AuditEventModel)
        .where(AuditEventModel.tenant_id == tenant_id)
        .order_by(AuditEventModel.sequence_no.asc())
    )
    res = await session.execute(stmt)
    events = list(res.scalars().all())

    expected_prev = "GENESIS"
    for idx, ev in enumerate(events, start=1):
        if ev.sequence_no != idx:
            return {
                "valid": False,
                "checked_count": len(events),
                "broken_at_sequence": ev.sequence_no,
                "reason": f"Sequence gap detected: expected {idx}, found {ev.sequence_no}.",
            }
        if ev.prev_hash != expected_prev:
            return {
                "valid": False,
                "checked_count": len(events),
                "broken_at_sequence": ev.sequence_no,
                "reason": "prev_hash mismatch.",
            }
        recomputed = compute_audit_hash(
            tenant_id=ev.tenant_id,
            sequence_no=ev.sequence_no,
            actor_id=ev.actor_id,
            action=ev.action,
            target_type=ev.target_type,
            target_id=ev.target_id,
            outcome=ev.outcome,
            prev_hash=ev.prev_hash,
            detail=ev.detail,
        )
        if recomputed != ev.entry_hash:
            return {
                "valid": False,
                "checked_count": len(events),
                "broken_at_sequence": ev.sequence_no,
                "reason": "entry_hash tamper detected.",
            }
        expected_prev = ev.entry_hash

    return {
        "valid": True,
        "checked_count": len(events),
        "head_hash": expected_prev,
    }
