"""Provider and event contracts for IdentitySentinel."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Generic, TypeVar
from pydantic import BaseModel, Field, field_validator


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


T = TypeVar("T")


class Page(BaseModel, Generic[T]):
    """Cursor-paginated response contract for all read-only connectors."""

    items: list[T] = Field(default_factory=list)
    next_cursor: str | None = None
    source_provider: str
    source_mode: str = "synthetic_fixture"  # synthetic_fixture | authorised_lab
    completeness_pct: float = 100.0
    warnings: list[str] = Field(default_factory=list)
    observed_at: datetime = Field(default_factory=utcnow)


class CapabilityReport(BaseModel):
    """Health and permission capability report returned by connector.health()."""

    provider: str
    source_mode: str
    healthy: bool
    read_only_enforced: bool = True
    endpoint_url: str
    tls_verified: bool = True
    granted_scopes: list[str] = Field(default_factory=list)
    missing_scopes: list[str] = Field(default_factory=list)
    licence_tier: str = "P2_EVAL"
    unsupported_capabilities: list[str] = Field(default_factory=list)
    checked_at: datetime = Field(default_factory=utcnow)
    error_message: str | None = None


class IdentityRecord(BaseModel):
    """Normalized identity record across AD, Entra ID, AWS IAM, and ICS/OT."""

    provider: str  # ad | entra | aws | ics
    source_mode: str = "synthetic_fixture"
    external_id: str
    principal_name: str
    display_name: str
    identity_type: str  # user | group | computer | service_principal | iam_role | iam_user | ot_operator | ot_vendor
    status: str = "active"
    is_privileged: bool = False
    tier: str = "Tier2"  # Tier0 | Tier1 | Tier2 | OT
    mfa_enrolled: bool | None = None  # None = UNKNOWN (e.g. missing AuditLog/AuthMethod permission)
    legacy_auth_allowed: bool | None = None
    last_activity_at: datetime | None = None
    owner_id: str | None = None
    department: str | None = None
    raw_attributes: dict[str, Any] = Field(default_factory=dict)
    observed_at: datetime = Field(default_factory=utcnow)


class EntitlementRecord(BaseModel):
    """Normalized group, directory role, app role, IAM policy, or OT conduit entitlement."""

    provider: str
    source_mode: str = "synthetic_fixture"
    external_id: str
    name: str
    entitlement_type: str  # ad_group | entra_directory_role | entra_app_role | aws_iam_policy | ot_zone_access
    resource_scope: str
    privilege_level: str = "standard"  # critical | high | medium | standard
    is_wildcard: bool = False
    permissions: list[str] = Field(default_factory=list)


class AssignmentRecord(BaseModel):
    """Normalized membership, role assignment, or trust relationship."""

    provider: str
    source_mode: str = "synthetic_fixture"
    identity_external_id: str
    entitlement_external_id: str
    assignment_type: str = "standing"  # standing | eligible | time_bound | inherited | trust
    granted_by: str | None = None
    expires_at: datetime | None = None
    raw_evidence: dict[str, Any] = Field(default_factory=dict)


class NormalizedEvent(BaseModel):
    """Normalized authentication, directory, privilege, EDR/NDR, or ICS event."""

    provider: str  # ad | entra | aws | wazuh | zeek | ics
    source_type: str
    source_mode: str = "synthetic_fixture"
    provider_event_id: str
    actor_id: str
    actor_display: str
    target_id: str
    target_display: str
    action: str
    outcome: str  # success | failure | unknown
    ip_address: str | None = None
    device_id: str | None = None
    auth_protocol: str | None = None
    observed_at: datetime = Field(default_factory=utcnow)
    redacted_payload: dict[str, Any] = Field(default_factory=dict)

    @field_validator("outcome")
    @classmethod
    def _validate_outcome(cls, v: str) -> str:
        norm = v.lower().strip()
        if norm not in {"success", "failure", "unknown"}:
            return "unknown"
        return norm
