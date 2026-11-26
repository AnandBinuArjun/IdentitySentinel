"""Database models for IdentitySentinel with strict tenant scoping and composite keys."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_uuid() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    """Base declarative class for all SQLAlchemy models."""


class TenantScopedMixin:
    """Mixin enforcing tenant_id, UUID primary key, and UTC timestamps on every tenant table."""

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class Tenant(Base):
    __tablename__ = "tenants"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    slug: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    environment_mode: Mapped[str] = mapped_column(
        String(32), default="synthetic_fixture", nullable=False
    )  # synthetic_fixture | authorised_lab
    lab_execution_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    connector_kill_switch: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    event_retention_days: Mapped[int] = mapped_column(Integer, default=30, nullable=False)
    finding_retention_days: Mapped[int] = mapped_column(Integer, default=90, nullable=False)
    audit_retention_days: Mapped[int] = mapped_column(Integer, default=180, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class User(TenantScopedMixin, Base):
    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("tenant_id", "external_sub", name="uq_user_tenant_sub"),)

    external_sub: Mapped[str] = mapped_column(String(128), nullable=False)
    email: Mapped[str] = mapped_column(String(255), nullable=False)
    display_name: Mapped[str] = mapped_column(String(128), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class RoleBinding(TenantScopedMixin, Base):
    __tablename__ = "role_bindings"
    __table_args__ = (UniqueConstraint("tenant_id", "user_id", "role", name="uq_role_binding"),)

    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id"), nullable=False)
    role: Mapped[str] = mapped_column(String(64), nullable=False)


class ConnectorConfig(TenantScopedMixin, Base):
    __tablename__ = "connectors"
    __table_args__ = (UniqueConstraint("tenant_id", "name", name="uq_connector_tenant_name"),)

    name: Mapped[str] = mapped_column(String(128), nullable=False)
    provider: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # ad | entra | aws | wazuh | zeek | fixtures | ics
    source_mode: Mapped[str] = mapped_column(
        String(32), default="synthetic_fixture", nullable=False
    )  # synthetic_fixture | authorised_lab
    endpoint_url: Mapped[str] = mapped_column(String(255), nullable=False)
    secret_ref: Mapped[str] = mapped_column(
        String(255), nullable=False
    )  # Indirect URI only, e.g. ref://env/AD_LDAPS_BIND_PW
    scopes_granted: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    licence_tier: Mapped[str] = mapped_column(String(64), default="P2_EVAL", nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    read_only: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_sync_status: Mapped[str] = mapped_column(String(32), default="NEVER_RUN", nullable=False)
    completeness_pct: Mapped[float] = mapped_column(Float, default=100.0, nullable=False)


class SyncRun(TenantScopedMixin, Base):
    __tablename__ = "sync_runs"

    connector_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("connectors.id", ondelete="CASCADE"), nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # queued | running | completed | partial | failed
    source_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    identities_synced: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    entitlements_synced: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    events_synced: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    warnings: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    error_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class EvidenceRecord(TenantScopedMixin, Base):
    __tablename__ = "evidence"

    source_provider: Mapped[str] = mapped_column(String(32), nullable=False)
    source_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    artifact_type: Mapped[str] = mapped_column(String(64), nullable=False)
    external_ref: Mapped[str] = mapped_column(String(255), nullable=False)
    summary: Mapped[str] = mapped_column(String(512), nullable=False)
    redacted_payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class IdentityRecordModel(TenantScopedMixin, Base):
    __tablename__ = "identities"
    __table_args__ = (
        UniqueConstraint("tenant_id", "provider", "external_id", name="uq_identity_provider_ext"),
        Index("ix_identities_tenant_type_status", "tenant_id", "identity_type", "status"),
    )

    provider: Mapped[str] = mapped_column(String(32), nullable=False)  # ad | entra | aws | ics
    source_mode: Mapped[str] = mapped_column(String(32), default="synthetic_fixture", nullable=False)
    external_id: Mapped[str] = mapped_column(String(255), nullable=False)
    principal_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(255), nullable=False)
    identity_type: Mapped[str] = mapped_column(
        String(64), nullable=False
    )  # user | group | computer | service_principal | iam_role | iam_user | ot_operator | ot_vendor
    status: Mapped[str] = mapped_column(String(32), default="active", nullable=False)
    is_privileged: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    tier: Mapped[str] = mapped_column(String(16), default="Tier2", nullable=False)  # Tier0 | Tier1 | Tier2 | OT
    mfa_enrolled: Mapped[bool | None] = mapped_column(Boolean, nullable=True)  # None = UNKNOWN
    legacy_auth_allowed: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    last_activity_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    owner_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    department: Mapped[str | None] = mapped_column(String(128), nullable=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    risk_factors: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    unknown_factors: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    raw_attributes: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    evidence_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    last_synced_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class GroupModel(TenantScopedMixin, Base):
    __tablename__ = "groups"
    __table_args__ = (
        UniqueConstraint("tenant_id", "provider", "external_id", name="uq_group_provider_ext"),
    )

    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    external_id: Mapped[str] = mapped_column(String(255), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    is_privileged: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)


class MembershipModel(TenantScopedMixin, Base):
    __tablename__ = "memberships"
    __table_args__ = (
        UniqueConstraint("tenant_id", "group_id", "member_identity_id", name="uq_membership"),
    )

    group_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    member_identity_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    evidence_id: Mapped[str] = mapped_column(String(36), nullable=False)


class EntitlementModel(TenantScopedMixin, Base):
    __tablename__ = "entitlements"
    __table_args__ = (
        UniqueConstraint("tenant_id", "provider", "external_id", name="uq_entitlement_provider_ext"),
    )

    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    source_mode: Mapped[str] = mapped_column(String(32), default="synthetic_fixture", nullable=False)
    external_id: Mapped[str] = mapped_column(String(255), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    entitlement_type: Mapped[str] = mapped_column(
        String(64), nullable=False
    )  # ad_group | entra_directory_role | entra_app_role | aws_iam_policy | ot_zone_access
    resource_scope: Mapped[str] = mapped_column(String(255), nullable=False)
    privilege_level: Mapped[str] = mapped_column(
        String(32), default="standard", nullable=False
    )  # critical | high | medium | standard
    is_wildcard: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    permissions_json: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)


class AssignmentModel(TenantScopedMixin, Base):
    __tablename__ = "assignments"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "identity_id",
            "entitlement_id",
            "assignment_type",
            name="uq_assignment_identity_entitlement",
        ),
    )

    identity_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    entitlement_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    assignment_type: Mapped[str] = mapped_column(
        String(32), default="standing", nullable=False
    )  # standing | eligible | time_bound | inherited
    granted_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    evidence_id: Mapped[str] = mapped_column(String(36), nullable=False)


class GraphEdgeModel(TenantScopedMixin, Base):
    __tablename__ = "graph_edges"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "source_node_id",
            "target_node_id",
            "edge_type",
            name="uq_graph_edge",
        ),
        Index("ix_graph_edges_tenant_source", "tenant_id", "source_node_id"),
        Index("ix_graph_edges_tenant_target", "tenant_id", "target_node_id"),
    )

    source_node_id: Mapped[str] = mapped_column(String(128), nullable=False)
    source_label: Mapped[str] = mapped_column(String(255), nullable=False)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_node_id: Mapped[str] = mapped_column(String(128), nullable=False)
    target_label: Mapped[str] = mapped_column(String(255), nullable=False)
    target_type: Mapped[str] = mapped_column(String(64), nullable=False)
    edge_type: Mapped[str] = mapped_column(
        String(64), nullable=False
    )  # MEMBER_OF | ASSIGNED_ROLE | CAN_ASSUME_ROLE | TRUSTS | APP_CREDENTIALS | OT_CONDUIT_ACCESS
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    source_mode: Mapped[str] = mapped_column(String(32), default="synthetic_fixture", nullable=False)
    is_privileged_path: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    evidence_id: Mapped[str] = mapped_column(String(36), nullable=False)
    explanation: Mapped[str] = mapped_column(String(512), nullable=False)


class FindingModel(TenantScopedMixin, Base):
    __tablename__ = "findings"
    __table_args__ = (
        Index("ix_findings_tenant_status_sev", "tenant_id", "status", "severity"),
    )

    rule_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    rule_version: Mapped[str] = mapped_column(String(32), nullable=False)
    rule_name: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(
        String(64), nullable=False
    )  # posture | conditional_access | pam | iga | ics
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    source_mode: Mapped[str] = mapped_column(String(32), default="synthetic_fixture", nullable=False)
    target_identity_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    target_display: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # PASS | FAIL | UNKNOWN | ERROR
    severity: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # critical | high | medium | low | info
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    remediation_hint: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_id: Mapped[str] = mapped_column(String(36), nullable=False)
    mitre_technique: Mapped[str | None] = mapped_column(String(64), nullable=True)


class NormalizedEventModel(TenantScopedMixin, Base):
    __tablename__ = "events"
    __table_args__ = (
        UniqueConstraint("tenant_id", "provider", "provider_event_id", name="uq_event_provider_id"),
        Index("ix_events_tenant_observed", "tenant_id", "observed_at"),
    )

    provider: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # ad | entra | aws | wazuh | zeek | ics
    source_type: Mapped[str] = mapped_column(String(64), nullable=False)
    source_mode: Mapped[str] = mapped_column(String(32), default="synthetic_fixture", nullable=False)
    provider_event_id: Mapped[str] = mapped_column(String(128), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    actor_display: Mapped[str] = mapped_column(String(255), nullable=False)
    target_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    target_display: Mapped[str] = mapped_column(String(255), nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)  # success | failure | unknown
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    device_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    auth_protocol: Mapped[str | None] = mapped_column(String(64), nullable=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ingested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    is_late_arrival: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    redacted_payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    evidence_id: Mapped[str] = mapped_column(String(36), nullable=False)


class IncidentModel(TenantScopedMixin, Base):
    __tablename__ = "incidents"
    __table_args__ = (
        UniqueConstraint("tenant_id", "dedup_key", name="uq_incident_dedup_key"),
        Index("ix_incidents_tenant_status_sev", "tenant_id", "status", "severity"),
    )

    dedup_key: Mapped[str] = mapped_column(String(255), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_version: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    domain: Mapped[str] = mapped_column(String(32), default="enterprise", nullable=False)  # enterprise | ics_ot
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    source_mode: Mapped[str] = mapped_column(String(32), default="synthetic_fixture", nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), default="open", nullable=False
    )  # open | investigating | containment_proposed | resolved
    actor_id: Mapped[str] = mapped_column(String(255), nullable=False)
    target_id: Mapped[str] = mapped_column(String(255), nullable=False)
    mitre_tactic: Mapped[str] = mapped_column(String(128), nullable=False)
    mitre_technique_id: Mapped[str] = mapped_column(String(64), nullable=False)
    mitre_framework: Mapped[str] = mapped_column(
        String(64), default="ATT&CK Enterprise v15", nullable=False
    )
    observed_facts: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    inferred_Assessment: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_actions: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    event_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    notes: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class IncidentEventLink(TenantScopedMixin, Base):
    __tablename__ = "incident_events"

    incident_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    event_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)


class AccessRequestModel(TenantScopedMixin, Base):
    __tablename__ = "access_requests"

    requester_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    requester_display: Mapped[str] = mapped_column(String(255), nullable=False)
    target_identity_id: Mapped[str] = mapped_column(String(36), nullable=False)
    entitlement_id: Mapped[str] = mapped_column(String(36), nullable=False)
    entitlement_name: Mapped[str] = mapped_column(String(255), nullable=False)
    justification: Mapped[str] = mapped_column(Text, nullable=False)
    ticket_ref: Mapped[str] = mapped_column(String(128), nullable=False)
    requested_duration_minutes: Mapped[int] = mapped_column(Integer, nullable=False)
    state: Mapped[str] = mapped_column(
        String(32), default="requested", nullable=False
    )  # requested -> reviewed -> approved/rejected -> scheduled -> active -> expired/revoked | needs_attention
    sod_Conflict_detected: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    sod_conflict_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    approvals_required: Mapped[int] = mapped_column(Integer, default=2, nullable=False)
    approvals_received: Mapped[int] = mapped_column(Integer, default=0, nullable=False)


class ApprovalModel(TenantScopedMixin, Base):
    __tablename__ = "approvals"

    subject_type: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # access_request | remediation
    subject_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    approver_id: Mapped[str] = mapped_column(String(128), nullable=False)
    approver_role: Mapped[str] = mapped_column(String(64), nullable=False)
    decision: Mapped[str] = mapped_column(String(32), nullable=False)  # approved | rejected
    comment: Mapped[str] = mapped_column(Text, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class GrantModel(TenantScopedMixin, Base):
    __tablename__ = "grants"
    __table_args__ = (Index("ix_grants_tenant_state_expires", "tenant_id", "state", "expires_at"),)

    access_request_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    identity_id: Mapped[str] = mapped_column(String(36), nullable=False)
    entitlement_id: Mapped[str] = mapped_column(String(36), nullable=False)
    entitlement_name: Mapped[str] = mapped_column(String(255), nullable=False)
    state: Mapped[str] = mapped_column(
        String(32), default="active", nullable=False
    )  # scheduled | active | expired | revoked | needs_attention
    activated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    external_ref: Mapped[str] = mapped_column(String(255), default="sim://pam/grant", nullable=False)
    failure_reason: Mapped[str | None] = mapped_column(Text, nullable=True)


class ReviewCampaignModel(TenantScopedMixin, Base):
    __tablename__ = "review_campaigns"

    name: Mapped[str] = mapped_column(String(255), nullable=False)
    scope_provider: Mapped[str] = mapped_column(String(32), nullable=False)
    reviewer_id: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), default="active", nullable=False
    )  # active | completed | overdue
    due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    total_items: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    completed_items: Mapped[int] = mapped_column(Integer, default=0, nullable=False)


class ReviewItemModel(TenantScopedMixin, Base):
    __tablename__ = "review_items"

    campaign_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    identity_id: Mapped[str] = mapped_column(String(36), nullable=False)
    identity_display: Mapped[str] = mapped_column(String(255), nullable=False)
    entitlement_id: Mapped[str] = mapped_column(String(36), nullable=False)
    entitlement_name: Mapped[str] = mapped_column(String(255), nullable=False)
    owner_id: Mapped[str] = mapped_column(String(128), nullable=False)
    decision: Mapped[str] = mapped_column(
        String(32), default="pending", nullable=False
    )  # pending | keep | revoke | escalate
    justification: Mapped[str | None] = mapped_column(Text, nullable=True)
    decided_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_overdue: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class LifecycleTaskModel(TenantScopedMixin, Base):
    __tablename__ = "lifecycle_tasks"

    workflow_type: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # joiner | mover | leaver
    identity_id: Mapped[str] = mapped_column(String(36), nullable=False)
    identity_display: Mapped[str] = mapped_column(String(255), nullable=False)
    previous_department: Mapped[str | None] = mapped_column(String(128), nullable=True)
    new_department: Mapped[str | None] = mapped_column(String(128), nullable=True)
    simulation_only: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    proposed_changes: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    sod_violations: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    evidence_id: Mapped[str] = mapped_column(String(36), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="simulated", nullable=False)


class PolicyModel(TenantScopedMixin, Base):
    __tablename__ = "policies"

    name: Mapped[str] = mapped_column(String(128), nullable=False)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    effect_default: Mapped[str] = mapped_column(String(16), default="DENY", nullable=False)
    required_signals: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    conditions: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class PolicyDecisionModel(TenantScopedMixin, Base):
    __tablename__ = "decisions"

    policy_id: Mapped[str] = mapped_column(String(36), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False)
    identity_id: Mapped[str] = mapped_column(String(128), nullable=False)
    resource: Mapped[str] = mapped_column(String(255), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[str] = mapped_column(
        String(16), nullable=False
    )  # ALLOW | DENY | UNKNOWN
    missing_signals: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    rationale: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    input_signals: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)


class RemediationPlanModel(TenantScopedMixin, Base):
    __tablename__ = "remediation_plans"

    requester_id: Mapped[str] = mapped_column(String(128), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    target_host: Mapped[str] = mapped_column(String(255), nullable=False)
    target_identity_id: Mapped[str] = mapped_column(String(128), nullable=False)
    action_type: Mapped[str] = mapped_column(
        String(64), nullable=False
    )  # remove_group_member | revoke_role | disable_test_account | revoke_session | isolate_ot_vendor_conduit
    domain: Mapped[str] = mapped_column(String(32), default="enterprise", nullable=False)
    state: Mapped[str] = mapped_column(
        String(32), default="draft", nullable=False
    )  # draft -> previewed -> approved -> executing -> verified/failed -> rollback_pending/rolled_back
    dry_run_preview: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    impact_assessment: Mapped[str] = mapped_column(Text, nullable=False)
    availability_impact: Mapped[str] = mapped_column(String(64), default="LOW", nullable=False)
    rollback_plan: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_id: Mapped[str] = mapped_column(String(36), nullable=False)
    approver_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approval_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class ExecutionAttemptModel(TenantScopedMixin, Base):
    __tablename__ = "execution_attempts"

    remediation_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    executor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    mode: Mapped[str] = mapped_column(String(32), nullable=False)  # dry_run | lab_gated_write
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)  # verified | blocked | failed
    gate_checks: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    verification_detail: Mapped[str] = mapped_column(Text, nullable=False)


class OutboxEventModel(TenantScopedMixin, Base):
    __tablename__ = "outbox"
    __table_args__ = (Index("ix_outbox_tenant_status", "tenant_id", "status"),)

    destination: Mapped[str] = mapped_column(String(64), default="splunk_hec", nullable=False)
    event_id: Mapped[str] = mapped_column(String(36), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), default="pending", nullable=False
    )  # pending | delivered | retrying | dead_letter
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    redacted_payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditEventModel(TenantScopedMixin, Base):
    __tablename__ = "audit_events"
    __table_args__ = (
        Index("ix_audit_tenant_seq", "tenant_id", "sequence_no"),
    )

    sequence_no: Mapped[int] = mapped_column(Integer, nullable=False)
    actor_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    actor_role: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    target_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_id: Mapped[str] = mapped_column(String(128), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)  # success | denied | error
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    detail: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False)
