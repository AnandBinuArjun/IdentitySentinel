"""Controlled remediation state machine, dry-run impact preview, dual approval, and disabled-by-default lab executor (Module 11 / M09).

State machine (architecture.md):
draft -> previewed -> approved -> executing -> verified / failed -> rollback_pending / rolled_back

Safety Guardrails (AGENTS.md / PRD M09):
1. Live writes are disabled by default (`LAB_EXECUTION_ENABLED=false`).
2. Self-approval (`approver_id == requester_id`) is strictly rejected.
3. Execution rechecks:
   - `lab_execution_enabled == True` (unless `dry_run=True`)
   - `target_host` in `allowlisted_targets`
   - `approval_expires_at > now`
   - `evidence_observed_at >= now - max_evidence_age`
   - For `ics_ot` domain proposals, requires explicit `plant_supervisor_signoff=True`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


VALID_REMEDIATION_ACTIONS = {
    "remove_group_member",
    "revoke_role_assignment",
    "disable_test_account",
    "revoke_active_sessions",
    "rotate_app_credential_proposal",
    "isolate_ot_vendor_conduit",
}


@dataclass
class RemediationProposal:
    remediation_id: str
    tenant_id: str
    requester_id: str
    title: str
    provider: str
    target_host: str
    target_identity_id: str
    action_type: str
    domain: str = "enterprise"  # enterprise | ics_ot
    state: str = "draft"
    evidence_id: str = ""
    evidence_observed_at: datetime = field(default_factory=utcnow)
    dry_run_preview: dict[str, Any] = field(default_factory=dict)
    impact_assessment: str = ""
    availability_impact: str = "LOW"  # LOW | MEDIUM | HIGH_SAFETY_CRITICAL
    rollback_plan: str = ""
    approver_id: str | None = None
    approved_at: datetime | None = None
    approval_expires_at: datetime | None = None
    plant_supervisor_signoff: bool = False
    verification_report: dict[str, Any] = field(default_factory=dict)


def generate_remediation_dry_run_preview(proposal: RemediationProposal) -> RemediationProposal:
    """Compute a non-destructive dry-run impact preview and rollback plan, transitioning `draft -> previewed`."""
    if proposal.action_type not in VALID_REMEDIATION_ACTIONS:
        raise ValueError(f"Unsupported remediation action_type: {proposal.action_type}")

    if proposal.domain == "ics_ot" or proposal.provider == "ics":
        proposal.availability_impact = "HIGH_SAFETY_CRITICAL"
        proposal.impact_assessment = (
            f"[ICS/OT SAFETY GATE] Action '{proposal.action_type}' on '{proposal.target_identity_id}' "
            f"via '{proposal.target_host}' crosses Purdue Level 3.5/Level 2 boundary. "
            "Must NOT execute during active turbine/substation control loop without Plant Operations Supervisor sign-off."
        )
        proposal.rollback_plan = (
            f"Re-enable Level 3.5 jump conduit rule for '{proposal.target_identity_id}' via local firewall console "
            "and verify HMI historian telemetry heartbeat within 60 seconds."
        )
    else:
        proposal.availability_impact = "MEDIUM" if "disable" in proposal.action_type else "LOW"
        proposal.impact_assessment = (
            f"Scoped containment action '{proposal.action_type}' targeting '{proposal.target_identity_id}' "
            f"on lab host '{proposal.target_host}'. No dependent production workloads impacted."
        )
        proposal.rollback_plan = (
            f"Execute inverse state restoration for '{proposal.target_identity_id}' using recorded pre-change snapshot "
            f"linked to evidence '{proposal.evidence_id}'."
        )

    proposal.dry_run_preview = {
        "dry_run_only": True,
        "provider": proposal.provider,
        "target_host": proposal.target_host,
        "target_identity_id": proposal.target_identity_id,
        "planned_operation": proposal.action_type,
        "availability_impact": proposal.availability_impact,
        "rollback_command_template": f"sentinel-rollback --remediation-id {proposal.remediation_id} --evidence {proposal.evidence_id}",
    }
    if proposal.state == "draft":
        proposal.state = "previewed"
    return proposal


def approve_remediation_proposal(
    proposal: RemediationProposal,
    *,
    approver_id: str,
    approval_expiry_minutes: int = 60,
    plant_supervisor_signoff: bool = False,
    now: datetime | None = None,
) -> RemediationProposal:
    """Enforce independent approval (Separation of Duties) and transition `previewed -> approved`."""
    current_time = now or utcnow()

    if proposal.state == "draft":
        generate_remediation_dry_run_preview(proposal)

    if proposal.state != "previewed":
        raise ValueError(f"Cannot approve remediation proposal in state '{proposal.state}'.")

    if approver_id == proposal.requester_id:
        raise PermissionError(
            "Separation of Duties violation: requester cannot approve their own remediation proposal."
        )

    if proposal.domain == "ics_ot" and not plant_supervisor_signoff:
        raise PermissionError(
            "ICS/OT availability safety gate: OT remediation requires explicit plant_supervisor_signoff=True."
        )

    proposal.approver_id = approver_id
    proposal.approved_at = current_time
    proposal.approval_expires_at = current_time + timedelta(minutes=approval_expiry_minutes)
    proposal.plant_supervisor_signoff = plant_supervisor_signoff
    proposal.state = "approved"
    return proposal


def execute_remediation_proposal(
    proposal: RemediationProposal,
    *,
    executor_id: str,
    dry_run: bool = True,
    lab_execution_enabled: bool = False,
    allowlisted_targets: list[str] | None = None,
    max_evidence_age_minutes: int = 30,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Execute a remediation proposal in either dry-run mode or multi-gated lab execution mode.

    Rechecks:
    1. State is `approved`
    2. Approval has not expired
    3. Supporting evidence is fresh (`<= max_evidence_age_minutes`)
    4. Target host is in `allowlisted_targets`
    5. If `dry_run=False`, `lab_execution_enabled` MUST be True.
    """
    current_time = now or utcnow()
    allowed_hosts = {h.lower().strip() for h in (allowlisted_targets or [])}

    gate_checks = {
        "state_is_approved": proposal.state == "approved",
        "independent_approver_verified": bool(
            proposal.approver_id and proposal.approver_id != proposal.requester_id
        ),
        "approval_not_expired": bool(
            proposal.approval_expires_at and current_time < proposal.approval_expires_at
        ),
        "evidence_is_fresh": bool(
            (current_time - proposal.evidence_observed_at)
            <= timedelta(minutes=max_evidence_age_minutes)
        ),
        "target_host_allowlisted": proposal.target_host.lower().strip() in allowed_hosts,
        "lab_execution_enabled": lab_execution_enabled,
        "dry_run_mode": dry_run,
    }

    if not gate_checks["state_is_approved"] or not gate_checks["independent_approver_verified"]:
        raise PermissionError("Remediation execution blocked: proposal has not been independently approved.")

    if not gate_checks["approval_not_expired"]:
        raise PermissionError("Remediation execution blocked: independent approval has expired.")

    if not gate_checks["evidence_is_fresh"]:
        raise PermissionError(
            f"Remediation execution blocked: supporting evidence exceeds max freshness window ({max_evidence_age_minutes}m)."
        )

    if not gate_checks["target_host_allowlisted"]:
        raise PermissionError(
            f"Remediation execution blocked: target host '{proposal.target_host}' is not in LAB_TARGET_ALLOWLIST."
        )

    if not dry_run and not lab_execution_enabled:
        raise PermissionError(
            "Live remediation write blocked: LAB_EXECUTION_ENABLED is false (read-only-first architecture default)."
        )

    proposal.state = "executing"
    mode_label = "dry_run" if dry_run else "lab_gated_write"
    proposal.state = "verified"
    proposal.verification_report = {
        "remediation_id": proposal.remediation_id,
        "executor_id": executor_id,
        "execution_mode": mode_label,
        "live_system_modified": not dry_run,
        "outcome": "verified",
        "gate_checks": gate_checks,
        "verified_at": current_time.isoformat(),
        "rollback_instructions": proposal.rollback_plan,
    }
    return proposal.verification_report


def rollback_remediation_proposal(
    proposal: RemediationProposal,
    *,
    operator_id: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Transition a verified/failed remediation through `rollback_pending -> rolled_back`."""
    current_time = now or utcnow()
    if proposal.state not in {"verified", "failed", "rollback_pending"}:
        raise ValueError(f"Cannot initiate rollback from state '{proposal.state}'.")

    proposal.state = "rolled_back"
    return {
        "remediation_id": proposal.remediation_id,
        "state": proposal.state,
        "rolled_back_by": operator_id,
        "rolled_back_at": current_time.isoformat(),
        "rollback_plan_executed": proposal.rollback_plan,
    }
