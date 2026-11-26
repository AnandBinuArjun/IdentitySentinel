"""Privileged Access Management (PAM) state machine, dual approval, and idempotent expiry worker (Module 5 / M03).

Note: As required by PRD M03, this module manages privileged inventory, standing privilege reviews,
time-limited access requests, dual approval, and expiry/revocation without claiming password vaulting.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


VALID_ACCESS_STATES = {
    "requested",
    "reviewed",
    "approved",
    "rejected",
    "scheduled",
    "active",
    "expired",
    "revoked",
    "needs_attention",
}

MAX_GRANT_DURATION_MINUTES = 480  # 8-hour maximum time-bound elevation


@dataclass
class AccessApprovalRecord:
    approver_id: str
    approver_role: str
    decision: str  # approved | rejected
    comment: str
    decided_at: datetime = field(default_factory=utcnow)


@dataclass
class TimeBoundAccessGrant:
    request_id: str
    tenant_id: str
    requester_id: str
    target_identity_id: str
    entitlement_id: str
    entitlement_name: str
    requested_duration_minutes: int
    justification: str
    ticket_ref: str
    approvals_required: int = 2
    state: str = "requested"
    approvals: list[AccessApprovalRecord] = field(default_factory=list)
    activated_at: datetime | None = None
    expires_at: datetime | None = None
    revoked_at: datetime | None = None
    failure_reason: str | None = None


def record_pam_approval_decision(
    grant: TimeBoundAccessGrant,
    *,
    approver_id: str,
    approver_role: str,
    decision: str,
    comment: str,
    now: datetime | None = None,
) -> TimeBoundAccessGrant:
    """Enforce Separation of Duties (no self-approval, distinct dual approvers) and transition PAM state."""
    current_time = now or utcnow()

    if grant.requested_duration_minutes <= 0 or grant.requested_duration_minutes > MAX_GRANT_DURATION_MINUTES:
        raise ValueError(
            f"Requested duration must be between 1 and {MAX_GRANT_DURATION_MINUTES} minutes."
        )

    if approver_id == grant.requester_id:
        raise PermissionError(
            "Separation of Duties violation: requester cannot approve or reject their own PAM access request."
        )

    if any(a.approver_id == approver_id for a in grant.approvals):
        raise ValueError(
            f"Approver '{approver_id}' has already recorded a decision on this PAM request; dual approval requires independent approvers."
        )

    if grant.state not in {"requested", "reviewed"}:
        raise ValueError(f"Cannot record decision on PAM request in state '{grant.state}'.")

    norm_decision = decision.lower().strip()
    if norm_decision not in {"approved", "rejected"}:
        raise ValueError("Decision must be 'approved' or 'rejected'.")

    grant.approvals.append(
        AccessApprovalRecord(
            approver_id=approver_id,
            approver_role=approver_role,
            decision=norm_decision,
            comment=comment,
            decided_at=current_time,
        )
    )

    if norm_decision == "rejected":
        grant.state = "rejected"
        return grant

    approved_count = sum(1 for a in grant.approvals if a.decision == "approved")
    if approved_count < grant.approvals_required:
        grant.state = "reviewed"
    else:
        grant.state = "active"
        grant.activated_at = current_time
        grant.expires_at = current_time + timedelta(minutes=grant.requested_duration_minutes)

    return grant


def process_expired_pam_grants(
    grants: list[TimeBoundAccessGrant],
    *,
    now: datetime | None = None,
    simulate_revocation_failure_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Idempotent expiry worker: revokes expired active grants and alerts on failed revocations."""
    current_time = now or utcnow()
    fail_ids = simulate_revocation_failure_ids or set()

    expired_now: list[str] = []
    already_terminal: list[str] = []
    failed_revocations: list[dict[str, str]] = []

    for g in grants:
        if g.state in {"expired", "revoked", "rejected"}:
            already_terminal.append(g.request_id)
            continue

        if g.state == "active" and g.expires_at is not None and current_time >= g.expires_at:
            if g.request_id in fail_ids:
                g.state = "needs_attention"
                g.failure_reason = "Provider revocation call timed out; high-priority SOC alert triggered."
                failed_revocations.append(
                    {
                        "request_id": g.request_id,
                        "target_identity_id": g.target_identity_id,
                        "entitlement_name": g.entitlement_name,
                        "reason": g.failure_reason,
                    }
                )
            else:
                g.state = "expired"
                g.revoked_at = current_time
                expired_now.append(g.request_id)

    return {
        "evaluated_at": current_time.isoformat(),
        "expired_grant_ids": expired_now,
        "idempotent_skipped_ids": already_terminal,
        "failed_revocations": failed_revocations,
    }
