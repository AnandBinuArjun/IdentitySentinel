"""FastAPI application implementing all /api/v1 endpoints with OIDC auth, RBAC, PostgreSQL RLS, and audit logging."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import uuid
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from sqlalchemy import select

from apps.api.audit import record_audit_event, verify_audit_chain
from apps.api.console_ui import CONSOLE_HTML
from apps.api.auth import (
    AuthenticatedPrincipal,
    get_current_principal,
    issue_local_oidc_token,
    require_permission,
)
from apps.api.config import Settings, get_settings
from apps.api.database import (
    AsyncCompatSession,
    get_db_session,
    init_db_sync,
    set_current_tenant_id,
)
from apps.api.models import (
    AccessRequestModel,
    ApprovalModel,
    AssignmentModel,
    AuditEventModel,
    ConnectorConfig,
    EntitlementModel,
    EvidenceRecord,
    ExecutionAttemptModel,
    FindingModel,
    GrantModel,
    GraphEdgeModel,
    IdentityRecordModel,
    IncidentModel,
    LifecycleTaskModel,
    NormalizedEventModel,
    OutboxEventModel,
    PolicyDecisionModel,
    PolicyModel,
    RemediationPlanModel,
    ReviewCampaignModel,
    ReviewItemModel,
    SyncRun,
    Tenant,
    utcnow,
)
from apps.api.services import (
    DEFAULT_DEMO_TENANT_ID,
    ensure_tenant_bootstrapped,
    execute_tenant_sync,
)
from packages.connectors.base import (
    validate_connector_endpoint,
    validate_secret_reference,
)
from packages.governance.iga import evaluate_sod_conflicts, simulate_jml_lifecycle_workflow
from packages.identity_graph import GraphEdge, IdentityGraphEngine
from packages.policy import evaluate_zero_trust_access
from packages.remediation import (
    RemediationProposal,
    approve_remediation_proposal,
    execute_remediation_proposal,
    generate_remediation_dry_run_preview,
    rollback_remediation_proposal,
)
from packages.reporting import export_records_redacted, generate_executive_and_posture_report


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="IdentitySentinel API",
        version="1.0.0",
        description=(
            "Read-only-first Hybrid Identity Security and Governance Platform "
            "(AD DS, Microsoft Entra ID, AWS IAM, PAM, IGA, ITDR, Zero Trust, Splunk SIEM, Simulated ICS/OT)."
        ),
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["*"],
    )

    @app.on_event("startup")
    async def _startup() -> None:
        init_db_sync()
        async for session in get_db_session():
            await ensure_tenant_bootstrapped(session, DEFAULT_DEMO_TENANT_ID)
            break

    @app.middleware("http")
    async def _request_id_and_tenant_cleanup(request: Request, call_next: Any) -> Any:
        req_id = request.headers.get("X-Request-ID") or f"req-{uuid.uuid4().hex[:12]}"
        request.state.request_id = req_id
        try:
            response = await call_next(request)
            response.headers["X-Request-ID"] = req_id
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["X-Frame-Options"] = "DENY"
            return response
        finally:
            set_current_tenant_id(None)

    return app


app = create_app()


# --- Pydantic Request Schemas ---


class DevTokenRequest(BaseModel):
    user_id: str = "usr-secops-analyst"
    tenant_id: str = DEFAULT_DEMO_TENANT_ID
    persona: str = "security_analyst"


class ConnectorCreateRequest(BaseModel):
    name: str = Field(..., min_length=3, max_length=128)
    provider: str = Field(..., pattern="^(ad|entra|aws|wazuh|zeek|fixtures|ics)$")
    source_mode: str = Field(default="synthetic_fixture", pattern="^(synthetic_fixture|authorised_lab)$")
    endpoint_url: str
    secret_ref: str
    scopes_granted: list[str] = Field(default_factory=list)
    licence_tier: str = "P2_EVAL"


class IncidentNoteRequest(BaseModel):
    note: str = Field(..., min_length=3, max_length=2000)
    status: str | None = None


class AccessRequestCreate(BaseModel):
    target_identity_id: str
    entitlement_id: str
    entitlement_name: str
    justification: str = Field(..., min_length=5, max_length=1000)
    ticket_ref: str = Field(..., min_length=3, max_length=64)
    requested_duration_minutes: int = Field(default=60, ge=5, le=480)
    current_entitlements: list[str] = Field(default_factory=list)


class AccessDecisionRequest(BaseModel):
    decision: str = Field(..., pattern="^(approved|rejected)$")
    comment: str = Field(..., min_length=3, max_length=500)


class ReviewCampaignCreate(BaseModel):
    name: str = Field(..., min_length=3, max_length=255)
    scope_provider: str = "all"
    due_in_days: int = Field(default=14, ge=1, le=90)


class ReviewItemDecisionRequest(BaseModel):
    decision: str = Field(..., pattern="^(keep|revoke|escalate)$")
    justification: str = Field(..., min_length=3, max_length=1000)


class JmlSimulationRequest(BaseModel):
    workflow_type: str = Field(..., pattern="^(joiner|mover|leaver)$")
    identity_id: str
    identity_display: str
    current_department: str | None = None
    new_department: str | None = None
    current_entitlements: list[str] = Field(default_factory=list)


class PolicyEvaluateRequest(BaseModel):
    identity_id: str
    identity_tier: str = "Tier0"
    resource: str
    action: str
    signals: dict[str, Any] = Field(default_factory=dict)


class RemediationCreateRequest(BaseModel):
    title: str = Field(..., min_length=5, max_length=255)
    provider: str = Field(..., pattern="^(ad|entra|aws|ics)$")
    domain: str = Field(default="enterprise", pattern="^(enterprise|ics_ot)$")
    target_host: str
    target_identity_id: str
    action_type: str
    evidence_id: str


class RemediationApproveRequest(BaseModel):
    comment: str = Field(default="Independent approval verified evidence and scope.", min_length=3)
    plant_supervisor_signoff: bool = False


class RemediationExecuteRequest(BaseModel):
    dry_run: bool = True


class TenantSettingsUpdateRequest(BaseModel):
    event_retention_days: int = Field(default=30, ge=7, le=365)
    finding_retention_days: int = Field(default=90, ge=30, le=730)
    audit_retention_days: int = Field(default=180, ge=90, le=1095)
    connector_kill_switch: bool = False


# --- Endpoints ---


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
async def serve_console_ui() -> HTMLResponse:
    """Serve the interactive 13-screen IdentitySentinel Dark Enterprise Console."""
    return HTMLResponse(content=CONSOLE_HTML)


@app.get("/api/v1/health")
async def health_check(settings: Settings = Depends(get_settings)) -> dict[str, Any]:
    return {
        "status": "healthy",
        "service": "identitysentinel-api",
        "version": "1.0.0",
        "read_only_default": True,
        "lab_execution_enabled": settings.lab_execution_enabled,
        "timestamp": utcnow().isoformat(),
    }


@app.post("/api/v1/auth/dev-token")
async def create_dev_persona_token(
    body: DevTokenRequest,
    settings: Settings = Depends(get_settings),
    session: AsyncCompatSession = Depends(get_db_session),
) -> dict[str, Any]:
    """Issue a short-lived OIDC JWT for switching personas in the local lab/demo console."""
    if settings.app_env == "production":
        raise HTTPException(status_code=403, detail="Dev persona switcher disabled in production.")
    await ensure_tenant_bootstrapped(session, body.tenant_id)
    token = issue_local_oidc_token(
        user_id=body.user_id,
        tenant_id=body.tenant_id,
        roles=[body.persona],
        display_name=f"{body.persona.replace('_', ' ').title()} ({body.user_id})",
    )
    return {
        "access_token": token,
        "token_type": "Bearer",
        "tenant_id": body.tenant_id,
        "user_id": body.user_id,
        "persona": body.persona,
    }


@app.get("/api/v1/overview")
async def get_overview_metrics(
    provider: str | None = Query(default=None),
    principal: AuthenticatedPrincipal = Depends(require_permission("inventory:read")),
    session: AsyncCompatSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """Return real database-backed overview metrics, provenance, and connector freshness."""
    await ensure_tenant_bootstrapped(session, principal.tenant_id)

    stmt_id = select(IdentityRecordModel).where(IdentityRecordModel.tenant_id == principal.tenant_id)
    stmt_find = select(FindingModel).where(FindingModel.tenant_id == principal.tenant_id)
    stmt_inc = select(IncidentModel).where(IncidentModel.tenant_id == principal.tenant_id)
    stmt_conn = select(ConnectorConfig).where(ConnectorConfig.tenant_id == principal.tenant_id)
    stmt_rev = select(ReviewItemModel).where(ReviewItemModel.tenant_id == principal.tenant_id)

    if provider and provider != "all":
        stmt_id = stmt_id.where(IdentityRecordModel.provider == provider)
        stmt_find = stmt_find.where(FindingModel.provider == provider)
        stmt_inc = stmt_inc.where(IncidentModel.provider == provider)

    identities = list((await session.execute(stmt_id)).scalars().all())
    findings = list((await session.execute(stmt_find)).scalars().all())
    incidents = list((await session.execute(stmt_inc)).scalars().all())
    connectors = list((await session.execute(stmt_conn)).scalars().all())
    review_items = list((await session.execute(stmt_rev)).scalars().all())

    posture_summary = {"PASS": 0, "FAIL": 0, "UNKNOWN": 0, "ERROR": 0}
    for f in findings:
        posture_summary[f.status] = posture_summary.get(f.status, 0) + 1

    completed_reviews = sum(1 for r in review_items if r.decision != "pending")
    overdue_reviews = sum(1 for r in review_items if r.is_overdue and r.decision == "pending")

    return {
        "tenant_id": principal.tenant_id,
        "source_modes": sorted({c.source_mode for c in connectors} or {"synthetic_fixture"}),
        "lab_execution_enabled": settings.lab_execution_enabled,
        "counts": {
            "total_identities": len(identities),
            "privileged_identities": sum(1 for i in identities if i.is_privileged),
            "tier0_identities": sum(1 for i in identities if i.tier == "Tier0"),
            "ot_ics_identities": sum(1 for i in identities if i.tier == "OT"),
            "high_risk_identities": sum(1 for i in identities if i.risk_score >= 70),
            "open_incidents": sum(1 for inc in incidents if inc.status != "resolved"),
            "critical_incidents": sum(1 for inc in incidents if inc.severity == "critical"),
            "review_items_total": len(review_items),
            "review_items_completed": completed_reviews,
            "review_items_overdue": overdue_reviews,
        },
        "posture_summary": posture_summary,
        "connectors": [
            {
                "id": c.id,
                "name": c.name,
                "provider": c.provider,
                "source_mode": c.source_mode,
                "read_only": c.read_only,
                "licence_tier": c.licence_tier,
                "last_sync_at": c.last_sync_at.isoformat() if c.last_sync_at else None,
                "last_sync_status": c.last_sync_status,
                "completeness_pct": c.completeness_pct,
            }
            for c in connectors
        ],
    }


@app.get("/api/v1/connectors")
async def list_connectors(
    principal: AuthenticatedPrincipal = Depends(require_permission("inventory:read")),
    session: AsyncCompatSession = Depends(get_db_session),
) -> dict[str, Any]:
    await ensure_tenant_bootstrapped(session, principal.tenant_id)
    res = await session.execute(
        select(ConnectorConfig).where(ConnectorConfig.tenant_id == principal.tenant_id)
    )
    rows = list(res.scalars().all())
    res_outbox = await session.execute(
        select(OutboxEventModel).where(OutboxEventModel.tenant_id == principal.tenant_id)
    )
    outbox_rows = list(res_outbox.scalars().all())
    return {
        "tenant_id": principal.tenant_id,
        "items": [
            {
                "id": r.id,
                "name": r.name,
                "provider": r.provider,
                "source_mode": r.source_mode,
                "endpoint_url": r.endpoint_url,
                "secret_ref": r.secret_ref,  # Only indirect URI reference returned, never raw secret
                "scopes_granted": r.scopes_granted,
                "licence_tier": r.licence_tier,
                "read_only": r.read_only,
                "enabled": r.enabled,
                "last_sync_at": r.last_sync_at.isoformat() if r.last_sync_at else None,
                "last_sync_status": r.last_sync_status,
                "completeness_pct": r.completeness_pct,
            }
            for r in rows
        ],
        "splunk_hec_health": {
            "delivered": sum(1 for o in outbox_rows if o.status == "delivered"),
            "retrying": sum(1 for o in outbox_rows if o.status == "retrying"),
            "dead_letter": sum(1 for o in outbox_rows if o.status == "dead_letter"),
        },
    }


@app.post("/api/v1/connectors", status_code=status.HTTP_201_CREATED)
async def register_connector(
    body: ConnectorCreateRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_permission("connectors:write")),
    session: AsyncCompatSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    try:
        validated_url = validate_connector_endpoint(body.endpoint_url, settings.allowlisted_targets)
        validated_ref = validate_secret_reference(body.secret_ref)
        if body.provider == "ad" and not validated_url.lower().startswith("ldaps://"):
            raise ValueError("AD connector requires ldaps:// scheme.")
        for sc in body.scopes_granted:
            if "readwrite" in sc.lower():
                raise ValueError(f"Read-only connector forbids write permission '{sc}'.")
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    conn = ConnectorConfig(
        tenant_id=principal.tenant_id,
        name=body.name,
        provider=body.provider,
        source_mode=body.source_mode,
        endpoint_url=validated_url,
        secret_ref=validated_ref,
        scopes_granted=body.scopes_granted,
        licence_tier=body.licence_tier,
        read_only=True,
    )
    session.add(conn)
    await session.flush()

    await record_audit_event(
        session,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.primary_role,
        action="connector.register",
        target_type="connector",
        target_id=conn.id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "req"),
        detail={"provider": conn.provider, "endpoint_url": conn.endpoint_url, "secret_ref": conn.secret_ref},
    )
    await session.commit()
    return {
        "id": conn.id,
        "name": conn.name,
        "provider": conn.provider,
        "source_mode": conn.source_mode,
        "endpoint_url": conn.endpoint_url,
        "secret_ref": conn.secret_ref,
        "read_only": conn.read_only,
    }


@app.post("/api/v1/connectors/{connector_id}/sync")
async def trigger_connector_sync(
    connector_id: str,
    principal: AuthenticatedPrincipal = Depends(require_permission("connectors:sync")),
    session: AsyncCompatSession = Depends(get_db_session),
) -> dict[str, Any]:
    res = await session.execute(
        select(ConnectorConfig).where(
            ConnectorConfig.id == connector_id,
            ConnectorConfig.tenant_id == principal.tenant_id,
        )
    )
    conn = res.scalar_one_or_none()
    if conn is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found in tenant.")

    try:
        summary = await execute_tenant_sync(
            session,
            tenant_id=principal.tenant_id,
            connector_id=connector_id,
            actor_id=principal.user_id,
            actor_role=principal.primary_role,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return summary


@app.get("/api/v1/identities")
async def list_identities(
    provider: str | None = Query(default=None),
    search: str | None = Query(default=None),
    privileged_only: bool = Query(default=False),
    cursor: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
    principal: AuthenticatedPrincipal = Depends(require_permission("inventory:read")),
    session: AsyncCompatSession = Depends(get_db_session),
) -> dict[str, Any]:
    await ensure_tenant_bootstrapped(session, principal.tenant_id)
    stmt = (
        select(IdentityRecordModel)
        .where(IdentityRecordModel.tenant_id == principal.tenant_id)
        .order_by(IdentityRecordModel.risk_score.desc(), IdentityRecordModel.principal_name.asc())
    )
    if provider and provider != "all":
        stmt = stmt.where(IdentityRecordModel.provider == provider)
    if privileged_only:
        stmt = stmt.where(IdentityRecordModel.is_privileged.is_(True))

    all_rows = list((await session.execute(stmt)).scalars().all())
    if search:
        q = search.lower().strip()
        all_rows = [
            r
            for r in all_rows
            if q in r.principal_name.lower()
            or q in r.display_name.lower()
            or q in r.external_id.lower()
        ]

    sliced = all_rows[cursor : cursor + limit]
    next_cursor = str(cursor + limit) if (cursor + limit) < len(all_rows) else None

    return {
        "tenant_id": principal.tenant_id,
        "total": len(all_rows),
        "next_cursor": next_cursor,
        "items": [
            {
                "id": r.id,
                "provider": r.provider,
                "source_mode": r.source_mode,
                "external_id": r.external_id,
                "principal_name": r.principal_name,
                "display_name": r.display_name,
                "identity_type": r.identity_type,
                "status": r.status,
                "is_privileged": r.is_privileged,
                "tier": r.tier,
                "mfa_enrolled": r.mfa_enrolled,
                "legacy_auth_allowed": r.legacy_auth_allowed,
                "last_activity_at": r.last_activity_at.isoformat() if r.last_activity_at else None,
                "owner_id": r.owner_id,
                "department": r.department,
                "risk_score": r.risk_score,
                "risk_factors": r.risk_factors,
                "unknown_factors": r.unknown_factors,
                "raw_attributes": r.raw_attributes,
                "evidence_id": r.evidence_id,
                "last_synced_at": r.last_synced_at.isoformat(),
            }
            for r in sliced
        ],
    }


@app.get("/api/v1/identities/{identity_id}")
async def get_identity_detail(
    identity_id: str,
    principal: AuthenticatedPrincipal = Depends(require_permission("inventory:read")),
    session: AsyncCompatSession = Depends(get_db_session),
) -> dict[str, Any]:
    """Lookup single identity by ID; returns 404 if row belongs to another tenant (IDOR prevention)."""
    res = await session.execute(
        select(IdentityRecordModel).where(
            IdentityRecordModel.id == identity_id,
            IdentityRecordModel.tenant_id == principal.tenant_id,
        )
    )
    row = res.scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Identity not found.")
    return {
        "id": row.id,
        "tenant_id": row.tenant_id,
        "provider": row.provider,
        "source_mode": row.source_mode,
        "external_id": row.external_id,
        "principal_name": row.principal_name,
        "display_name": row.display_name,
        "identity_type": row.identity_type,
        "tier": row.tier,
        "is_privileged": row.is_privileged,
        "risk_score": row.risk_score,
        "risk_factors": row.risk_factors,
        "unknown_factors": row.unknown_factors,
        "raw_attributes": row.raw_attributes,
        "evidence_id": row.evidence_id,
    }


@app.get("/api/v1/entitlements")
async def list_entitlements(
    principal: AuthenticatedPrincipal = Depends(require_permission("inventory:read")),
    session: AsyncCompatSession = Depends(get_db_session),
) -> dict[str, Any]:
    await ensure_tenant_bootstrapped(session, principal.tenant_id)
    res = await session.execute(
        select(EntitlementModel).where(EntitlementModel.tenant_id == principal.tenant_id)
    )
    rows = list(res.scalars().all())
    return {
        "tenant_id": principal.tenant_id,
        "items": [
            {
                "id": r.id,
                "provider": r.provider,
                "source_mode": r.source_mode,
                "external_id": r.external_id,
                "name": r.name,
                "entitlement_type": r.entitlement_type,
                "resource_scope": r.resource_scope,
                "privilege_level": r.privilege_level,
                "is_wildcard": r.is_wildcard,
                "permissions": r.permissions_json,
            }
            for r in rows
        ],
    }


@app.get("/api/v1/graph")
async def get_identity_graph(
    start_node_id: str | None = Query(default=None),
    max_depth: int = Query(default=6, ge=1, le=10),
    principal: AuthenticatedPrincipal = Depends(require_permission("graph:read")),
    session: AsyncCompatSession = Depends(get_db_session),
) -> dict[str, Any]:
    await ensure_tenant_bootstrapped(session, principal.tenant_id)
    res = await session.execute(
        select(GraphEdgeModel).where(GraphEdgeModel.tenant_id == principal.tenant_id)
    )
    edge_rows = list(res.scalars().all())
    edges = [
        GraphEdge(
            tenant_id=e.tenant_id,
            source_node_id=e.source_node_id,
            source_label=e.source_label,
            source_type=e.source_type,
            target_node_id=e.target_node_id,
            target_label=e.target_label,
            target_type=e.target_type,
            edge_type=e.edge_type,
            provider=e.provider,
            source_mode=e.source_mode,
            is_privileged_path=e.is_privileged_path,
            evidence_id=e.evidence_id,
            explanation=e.explanation,
        )
        for e in edge_rows
    ]
    engine = IdentityGraphEngine(tenant_id=principal.tenant_id, edges=edges)
    return engine.find_privilege_paths(start_node_id=start_node_id, max_depth=max_depth)


@app.get("/api/v1/findings")
async def list_findings(
    category: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    provider: str | None = Query(default=None),
    principal: AuthenticatedPrincipal = Depends(require_permission("findings:read")),
    session: AsyncCompatSession = Depends(get_db_session),
) -> dict[str, Any]:
    await ensure_tenant_bootstrapped(session, principal.tenant_id)
    stmt = select(FindingModel).where(FindingModel.tenant_id == principal.tenant_id)
    if category and category != "all":
        stmt = stmt.where(FindingModel.category == category)
    if status_filter and status_filter != "all":
        stmt = stmt.where(FindingModel.status == status_filter)
    if provider and provider != "all":
        stmt = stmt.where(FindingModel.provider == provider)

    rows = list((await session.execute(stmt)).scalars().all())
    return {
        "tenant_id": principal.tenant_id,
        "total": len(rows),
        "items": [
            {
                "id": r.id,
                "rule_id": r.rule_id,
                "rule_version": r.rule_version,
                "rule_name": r.rule_name,
                "category": r.category,
                "provider": r.provider,
                "source_mode": r.source_mode,
                "target_identity_id": r.target_identity_id,
                "target_display": r.target_display,
                "status": r.status,
                "severity": r.severity,
                "rationale": r.rationale,
                "remediation_hint": r.remediation_hint,
                "evidence_id": r.evidence_id,
                "mitre_technique": r.mitre_technique,
            }
            for r in rows
        ],
    }


@app.get("/api/v1/events")
async def list_events(
    provider: str | None = Query(default=None),
    principal: AuthenticatedPrincipal = Depends(require_permission("events:read")),
    session: AsyncCompatSession = Depends(get_db_session),
) -> dict[str, Any]:
    await ensure_tenant_bootstrapped(session, principal.tenant_id)
    stmt = (
        select(NormalizedEventModel)
        .where(NormalizedEventModel.tenant_id == principal.tenant_id)
        .order_by(NormalizedEventModel.observed_at.desc())
    )
    if provider and provider != "all":
        stmt = stmt.where(NormalizedEventModel.provider == provider)
    rows = list((await session.execute(stmt)).scalars().all())
    return {
        "tenant_id": principal.tenant_id,
        "total": len(rows),
        "items": [
            {
                "id": r.id,
                "provider": r.provider,
                "source_type": r.source_type,
                "source_mode": r.source_mode,
                "provider_event_id": r.provider_event_id,
                "actor_id": r.actor_id,
                "actor_display": r.actor_display,
                "target_id": r.target_id,
                "target_display": r.target_display,
                "action": r.action,
                "outcome": r.outcome,
                "ip_address": r.ip_address,
                "device_id": r.device_id,
                "auth_protocol": r.auth_protocol,
                "observed_at": r.observed_at.isoformat(),
                "redacted_payload": r.redacted_payload,
                "evidence_id": r.evidence_id,
            }
            for r in rows
        ],
    }


@app.get("/api/v1/incidents")
async def list_incidents(
    domain: str | None = Query(default=None),
    principal: AuthenticatedPrincipal = Depends(require_permission("incidents:read")),
    session: AsyncCompatSession = Depends(get_db_session),
) -> dict[str, Any]:
    await ensure_tenant_bootstrapped(session, principal.tenant_id)
    stmt = (
        select(IncidentModel)
        .where(IncidentModel.tenant_id == principal.tenant_id)
        .order_by(IncidentModel.last_seen_at.desc())
    )
    if domain and domain != "all":
        stmt = stmt.where(IncidentModel.domain == domain)
    rows = list((await session.execute(stmt)).scalars().all())
    return {
        "tenant_id": principal.tenant_id,
        "total": len(rows),
        "items": [
            {
                "id": r.id,
                "dedup_key": r.dedup_key,
                "rule_id": r.rule_id,
                "rule_version": r.rule_version,
                "title": r.title,
                "domain": r.domain,
                "provider": r.provider,
                "source_mode": r.source_mode,
                "severity": r.severity,
                "status": r.status,
                "actor_id": r.actor_id,
                "target_id": r.target_id,
                "mitre_tactic": r.mitre_tactic,
                "mitre_technique_id": r.mitre_technique_id,
                "mitre_framework": r.mitre_framework,
                "observed_facts": r.observed_facts,
                "inferred_assessment": r.inferred_Assessment,
                "recommended_actions": r.recommended_actions,
                "event_count": r.event_count,
                "notes": r.notes,
                "first_seen_at": r.first_seen_at.isoformat(),
                "last_seen_at": r.last_seen_at.isoformat(),
            }
            for r in rows
        ],
    }


@app.post("/api/v1/incidents/{incident_id}/notes")
async def add_incident_investigation_note(
    incident_id: str,
    body: IncidentNoteRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_permission("incidents:write")),
    session: AsyncCompatSession = Depends(get_db_session),
) -> dict[str, Any]:
    res = await session.execute(
        select(IncidentModel).where(
            IncidentModel.id == incident_id,
            IncidentModel.tenant_id == principal.tenant_id,
        )
    )
    inc = res.scalar_one_or_none()
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")

    note_entry = {
        "author_id": principal.user_id,
        "author_role": principal.primary_role,
        "note": body.note,
        "created_at": utcnow().isoformat(),
    }
    inc.notes = [*(inc.notes or []), note_entry]
    if body.status in {"open", "investigating", "containment_proposed", "resolved"}:
        inc.status = body.status

    await record_audit_event(
        session,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.primary_role,
        action="incident.note.added",
        target_type="incident",
        target_id=inc.id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "req"),
        detail={"status": inc.status},
    )
    await session.commit()
    return {"id": inc.id, "status": inc.status, "notes": inc.notes}


@app.get("/api/v1/access-requests")
async def list_access_requests(
    principal: AuthenticatedPrincipal = Depends(require_permission("access_requests:read")),
    session: AsyncCompatSession = Depends(get_db_session),
) -> dict[str, Any]:
    await ensure_tenant_bootstrapped(session, principal.tenant_id)
    res_reqs = await session.execute(
        select(AccessRequestModel)
        .where(AccessRequestModel.tenant_id == principal.tenant_id)
        .order_by(AccessRequestModel.created_at.desc())
    )
    reqs = list(res_reqs.scalars().all())
    res_grants = await session.execute(
        select(GrantModel).where(GrantModel.tenant_id == principal.tenant_id)
    )
    grants = list(res_grants.scalars().all())
    return {
        "tenant_id": principal.tenant_id,
        "requests": [
            {
                "id": r.id,
                "requester_id": r.requester_id,
                "requester_display": r.requester_display,
                "target_identity_id": r.target_identity_id,
                "entitlement_id": r.entitlement_id,
                "entitlement_name": r.entitlement_name,
                "justification": r.justification,
                "ticket_ref": r.ticket_ref,
                "requested_duration_minutes": r.requested_duration_minutes,
                "state": r.state,
                "sod_conflict_detected": r.sod_Conflict_detected,
                "sod_conflict_reason": r.sod_conflict_reason,
                "approvals_required": r.approvals_required,
                "approvals_received": r.approvals_received,
                "created_at": r.created_at.isoformat(),
            }
            for r in reqs
        ],
        "grants": [
            {
                "id": g.id,
                "access_request_id": g.access_request_id,
                "identity_id": g.identity_id,
                "entitlement_name": g.entitlement_name,
                "state": g.state,
                "activated_at": g.activated_at.isoformat(),
                "expires_at": g.expires_at.isoformat(),
                "revoked_at": g.revoked_at.isoformat() if g.revoked_at else None,
                "failure_reason": g.failure_reason,
            }
            for g in grants
        ],
    }


@app.post("/api/v1/access-requests", status_code=status.HTTP_201_CREATED)
async def create_access_request(
    body: AccessRequestCreate,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_permission("access_requests:create")),
    session: AsyncCompatSession = Depends(get_db_session),
) -> dict[str, Any]:
    sod_conflicts = evaluate_sod_conflicts(
        set(body.current_entitlements),
        body.entitlement_name,
    )
    sod_reason = "; ".join(f"{c['rule_id']}: {c['name']}" for c in sod_conflicts) if sod_conflicts else None

    req_row = AccessRequestModel(
        tenant_id=principal.tenant_id,
        requester_id=principal.user_id,
        requester_display=principal.display_name,
        target_identity_id=body.target_identity_id,
        entitlement_id=body.entitlement_id,
        entitlement_name=body.entitlement_name,
        justification=body.justification,
        ticket_ref=body.ticket_ref,
        requested_duration_minutes=body.requested_duration_minutes,
        state="requested",
        sod_Conflict_detected=len(sod_conflicts) > 0,
        sod_conflict_reason=sod_reason,
        approvals_required=2,
        approvals_received=0,
    )
    session.add(req_row)
    await session.flush()

    await record_audit_event(
        session,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.primary_role,
        action="pam.access_request.created",
        target_type="access_request",
        target_id=req_row.id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "req"),
        detail={
            "entitlement_name": req_row.entitlement_name,
            "duration_minutes": req_row.requested_duration_minutes,
            "sod_conflict_detected": req_row.sod_Conflict_detected,
        },
    )
    await session.commit()
    return {
        "id": req_row.id,
        "state": req_row.state,
        "requester_id": req_row.requester_id,
        "entitlement_name": req_row.entitlement_name,
        "sod_conflict_detected": req_row.sod_Conflict_detected,
        "sod_conflict_reason": req_row.sod_conflict_reason,
        "approvals_required": req_row.approvals_required,
        "approvals_received": req_row.approvals_received,
    }


@app.post("/api/v1/access-requests/{request_id}/decisions")
async def decide_access_request(
    request_id: str,
    body: AccessDecisionRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_permission("access_requests:decide")),
    session: AsyncCompatSession = Depends(get_db_session),
) -> dict[str, Any]:
    res = await session.execute(
        select(AccessRequestModel).where(
            AccessRequestModel.id == request_id,
            AccessRequestModel.tenant_id == principal.tenant_id,
        )
    )
    req_row = res.scalar_one_or_none()
    if req_row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Access request not found.")

    if principal.user_id == req_row.requester_id:
        await record_audit_event(
            session,
            tenant_id=principal.tenant_id,
            actor_id=principal.user_id,
            actor_role=principal.primary_role,
            action="pam.access_request.self_approval_blocked",
            target_type="access_request",
            target_id=req_row.id,
            outcome="denied",
            request_id=getattr(request.state, "request_id", "req"),
        )
        await session.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Separation of Duties violation: requester cannot approve or reject their own access request.",
        )

    if req_row.state not in {"requested", "reviewed"}:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Invalid state transition from '{req_row.state}'.",
        )

    res_prior = await session.execute(
        select(ApprovalModel).where(
            ApprovalModel.tenant_id == principal.tenant_id,
            ApprovalModel.subject_type == "access_request",
            ApprovalModel.subject_id == req_row.id,
            ApprovalModel.approver_id == principal.user_id,
        )
    )
    if res_prior.scalar_one_or_none() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Dual approval requires two distinct approvers; you have already recorded a decision.",
        )

    now = utcnow()
    session.add(
        ApprovalModel(
            tenant_id=principal.tenant_id,
            subject_type="access_request",
            subject_id=req_row.id,
            approver_id=principal.user_id,
            approver_role=principal.primary_role,
            decision=body.decision,
            comment=body.comment,
            expires_at=now + timedelta(minutes=60),
        )
    )

    grant_id: str | None = None
    if body.decision == "rejected":
        req_row.state = "rejected"
    else:
        req_row.approvals_received += 1
        if req_row.approvals_received < req_row.approvals_required:
            req_row.state = "reviewed"
        else:
            req_row.state = "active"
            grant = GrantModel(
                tenant_id=principal.tenant_id,
                access_request_id=req_row.id,
                identity_id=req_row.target_identity_id,
                entitlement_id=req_row.entitlement_id,
                entitlement_name=req_row.entitlement_name,
                state="active",
                activated_at=now,
                expires_at=now + timedelta(minutes=req_row.requested_duration_minutes),
            )
            session.add(grant)
            await session.flush()
            grant_id = grant.id

    await record_audit_event(
        session,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.primary_role,
        action=f"pam.access_request.{body.decision}",
        target_type="access_request",
        target_id=req_row.id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "req"),
        detail={"new_state": req_row.state, "approvals_received": req_row.approvals_received},
    )
    await session.commit()
    return {
        "id": req_row.id,
        "state": req_row.state,
        "approvals_received": req_row.approvals_received,
        "approvals_required": req_row.approvals_required,
        "grant_id": grant_id,
    }


@app.get("/api/v1/reviews")
async def list_reviews(
    principal: AuthenticatedPrincipal = Depends(require_permission("reviews:read")),
    session: AsyncCompatSession = Depends(get_db_session),
) -> dict[str, Any]:
    await ensure_tenant_bootstrapped(session, principal.tenant_id)
    camps = list(
        (
            await session.execute(
                select(ReviewCampaignModel).where(ReviewCampaignModel.tenant_id == principal.tenant_id)
            )
        )
        .scalars()
        .all()
    )
    items = list(
        (
            await session.execute(
                select(ReviewItemModel).where(ReviewItemModel.tenant_id == principal.tenant_id)
            )
        )
        .scalars()
        .all()
    )
    tasks = list(
        (
            await session.execute(
                select(LifecycleTaskModel).where(LifecycleTaskModel.tenant_id == principal.tenant_id)
            )
        )
        .scalars()
        .all()
    )
    return {
        "tenant_id": principal.tenant_id,
        "campaigns": [
            {
                "id": c.id,
                "name": c.name,
                "scope_provider": c.scope_provider,
                "reviewer_id": c.reviewer_id,
                "status": c.status,
                "due_at": c.due_at.isoformat(),
                "total_items": c.total_items,
                "completed_items": c.completed_items,
            }
            for c in camps
        ],
        "items": [
            {
                "id": i.id,
                "campaign_id": i.campaign_id,
                "identity_id": i.identity_id,
                "identity_display": i.identity_display,
                "entitlement_id": i.entitlement_id,
                "entitlement_name": i.entitlement_name,
                "owner_id": i.owner_id,
                "decision": i.decision,
                "justification": i.justification,
                "decided_by": i.decided_by,
                "is_overdue": i.is_overdue,
            }
            for i in items
        ],
        "lifecycle_simulations": [
            {
                "id": t.id,
                "workflow_type": t.workflow_type,
                "identity_display": t.identity_display,
                "simulation_only": t.simulation_only,
                "proposed_changes": t.proposed_changes,
                "sod_violations": t.sod_violations,
                "created_at": t.created_at.isoformat(),
            }
            for t in tasks
        ],
    }


@app.post("/api/v1/reviews", status_code=status.HTTP_201_CREATED)
async def create_review_campaign(
    body: ReviewCampaignCreate,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_permission("reviews:create")),
    session: AsyncCompatSession = Depends(get_db_session),
) -> dict[str, Any]:
    camp = ReviewCampaignModel(
        tenant_id=principal.tenant_id,
        name=body.name,
        scope_provider=body.scope_provider,
        reviewer_id=principal.user_id,
        status="active",
        due_at=utcnow() + timedelta(days=body.due_in_days),
        total_items=0,
        completed_items=0,
    )
    session.add(camp)
    await session.flush()

    await record_audit_event(
        session,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.primary_role,
        action="iga.campaign.created",
        target_type="review_campaign",
        target_id=camp.id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "req"),
    )
    await session.commit()
    return {"id": camp.id, "name": camp.name, "status": camp.status}


@app.post("/api/v1/review-items/{item_id}/decision")
async def record_review_item_decision(
    item_id: str,
    body: ReviewItemDecisionRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_permission("reviews:decide")),
    session: AsyncCompatSession = Depends(get_db_session),
) -> dict[str, Any]:
    res = await session.execute(
        select(ReviewItemModel).where(
            ReviewItemModel.id == item_id,
            ReviewItemModel.tenant_id == principal.tenant_id,
        )
    )
    item = res.scalar_one_or_none()
    if item is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Review item not found.")

    was_pending = item.decision == "pending"
    item.decision = body.decision
    item.justification = body.justification
    item.decided_by = principal.user_id
    item.decided_at = utcnow()
    item.is_overdue = False

    if was_pending:
        res_camp = await session.execute(
            select(ReviewCampaignModel).where(
                ReviewCampaignModel.id == item.campaign_id,
                ReviewCampaignModel.tenant_id == principal.tenant_id,
            )
        )
        camp = res_camp.scalar_one_or_none()
        if camp:
            camp.completed_items += 1
            if camp.completed_items >= camp.total_items:
                camp.status = "completed"

    await record_audit_event(
        session,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.primary_role,
        action=f"iga.review_item.{body.decision}",
        target_type="review_item",
        target_id=item.id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "req"),
        detail={"entitlement_name": item.entitlement_name},
    )
    await session.commit()
    return {"id": item.id, "decision": item.decision, "decided_by": item.decided_by}


@app.post("/api/v1/reviews/jml-simulate")
async def run_jml_simulation_endpoint(
    body: JmlSimulationRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_permission("lifecycle:simulate")),
    session: AsyncCompatSession = Depends(get_db_session),
) -> dict[str, Any]:
    sim = simulate_jml_lifecycle_workflow(
        workflow_type=body.workflow_type,
        identity_id=body.identity_id,
        identity_display=body.identity_display,
        current_department=body.current_department,
        new_department=body.new_department,
        current_entitlements=body.current_entitlements,
    )
    ev = EvidenceRecord(
        tenant_id=principal.tenant_id,
        source_provider="iga_simulator",
        source_mode="synthetic_fixture",
        artifact_type=f"jml_{body.workflow_type}_simulation",
        external_ref=body.identity_id,
        summary=f"Simulated {body.workflow_type} lifecycle workflow for {body.identity_display}",
        redacted_payload=sim,
    )
    session.add(ev)
    await session.flush()

    task = LifecycleTaskModel(
        tenant_id=principal.tenant_id,
        workflow_type=body.workflow_type,
        identity_id=body.identity_id,
        identity_display=body.identity_display,
        previous_department=body.current_department,
        new_department=body.new_department,
        simulation_only=True,
        proposed_changes=sim["proposed_changes"],
        sod_violations=sim["sod_violations"],
        evidence_id=ev.id,
    )
    session.add(task)
    await record_audit_event(
        session,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.primary_role,
        action=f"iga.jml.{body.workflow_type}.simulated",
        target_type="identity",
        target_id=body.identity_id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "req"),
    )
    await session.commit()
    return {**sim, "evidence_id": ev.id}


@app.post("/api/v1/policies/evaluate")
async def evaluate_policy_endpoint(
    body: PolicyEvaluateRequest,
    principal: AuthenticatedPrincipal = Depends(require_permission("policies:evaluate")),
    session: AsyncCompatSession = Depends(get_db_session),
) -> dict[str, Any]:
    result = evaluate_zero_trust_access(
        identity_id=body.identity_id,
        identity_tier=body.identity_tier,
        resource=body.resource,
        action=body.action,
        signals=body.signals,
    )
    decision_row = PolicyDecisionModel(
        tenant_id=principal.tenant_id,
        policy_id=result.policy_id,
        policy_version=result.policy_version,
        identity_id=body.identity_id,
        resource=body.resource,
        action=body.action,
        outcome=result.outcome,
        missing_signals=result.missing_signals,
        rationale=result.rationale,
        input_signals=body.signals,
    )
    session.add(decision_row)
    await session.commit()
    return result.to_dict()


@app.get("/api/v1/remediations")
async def list_remediations(
    principal: AuthenticatedPrincipal = Depends(require_permission("remediations:read")),
    session: AsyncCompatSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    await ensure_tenant_bootstrapped(session, principal.tenant_id)
    rows = list(
        (
            await session.execute(
                select(RemediationPlanModel)
                .where(RemediationPlanModel.tenant_id == principal.tenant_id)
                .order_by(RemediationPlanModel.created_at.desc())
            )
        )
        .scalars()
        .all()
    )
    return {
        "tenant_id": principal.tenant_id,
        "lab_execution_enabled": settings.lab_execution_enabled,
        "allowlisted_targets": settings.allowlisted_targets,
        "items": [
            {
                "id": r.id,
                "requester_id": r.requester_id,
                "title": r.title,
                "provider": r.provider,
                "domain": r.domain,
                "target_host": r.target_host,
                "target_identity_id": r.target_identity_id,
                "action_type": r.action_type,
                "state": r.state,
                "dry_run_preview": r.dry_run_preview,
                "impact_assessment": r.impact_assessment,
                "availability_impact": r.availability_impact,
                "rollback_plan": r.rollback_plan,
                "evidence_id": r.evidence_id,
                "approver_id": r.approver_id,
                "approved_at": r.approved_at.isoformat() if r.approved_at else None,
                "approval_expires_at": r.approval_expires_at.isoformat() if r.approval_expires_at else None,
            }
            for r in rows
        ],
    }


@app.post("/api/v1/remediations", status_code=status.HTTP_201_CREATED)
async def create_remediation_proposal(
    body: RemediationCreateRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_permission("remediations:propose")),
    session: AsyncCompatSession = Depends(get_db_session),
) -> dict[str, Any]:
    proposal = RemediationProposal(
        remediation_id=str(uuid.uuid4()),
        tenant_id=principal.tenant_id,
        requester_id=principal.user_id,
        title=body.title,
        provider=body.provider,
        domain=body.domain,
        target_host=body.target_host,
        target_identity_id=body.target_identity_id,
        action_type=body.action_type,
        evidence_id=body.evidence_id,
    )
    try:
        generate_remediation_dry_run_preview(proposal)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    row = RemediationPlanModel(
        id=proposal.remediation_id,
        tenant_id=principal.tenant_id,
        requester_id=principal.user_id,
        title=proposal.title,
        provider=proposal.provider,
        domain=proposal.domain,
        target_host=proposal.target_host,
        target_identity_id=proposal.target_identity_id,
        action_type=proposal.action_type,
        state=proposal.state,
        dry_run_preview=proposal.dry_run_preview,
        impact_assessment=proposal.impact_assessment,
        availability_impact=proposal.availability_impact,
        rollback_plan=proposal.rollback_plan,
        evidence_id=proposal.evidence_id,
    )
    session.add(row)
    await record_audit_event(
        session,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.primary_role,
        action="remediation.proposal.created",
        target_type="remediation",
        target_id=row.id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "req"),
        detail={"action_type": row.action_type, "target_host": row.target_host, "state": row.state},
    )
    await session.commit()
    return {
        "id": row.id,
        "state": row.state,
        "dry_run_preview": row.dry_run_preview,
        "impact_assessment": row.impact_assessment,
        "availability_impact": row.availability_impact,
        "rollback_plan": row.rollback_plan,
    }


@app.post("/api/v1/remediations/{remediation_id}/approve")
async def approve_remediation_endpoint(
    remediation_id: str,
    body: RemediationApproveRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_permission("remediations:approve")),
    session: AsyncCompatSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    res = await session.execute(
        select(RemediationPlanModel).where(
            RemediationPlanModel.id == remediation_id,
            RemediationPlanModel.tenant_id == principal.tenant_id,
        )
    )
    row = res.scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remediation plan not found.")

    proposal = RemediationProposal(
        remediation_id=row.id,
        tenant_id=row.tenant_id,
        requester_id=row.requester_id,
        title=row.title,
        provider=row.provider,
        domain=row.domain,
        target_host=row.target_host,
        target_identity_id=row.target_identity_id,
        action_type=row.action_type,
        state=row.state,
        evidence_id=row.evidence_id,
    )
    try:
        approve_remediation_proposal(
            proposal,
            approver_id=principal.user_id,
            approval_expiry_minutes=settings.approval_expiry_minutes,
            plant_supervisor_signoff=body.plant_supervisor_signoff,
        )
    except PermissionError as exc:
        await record_audit_event(
            session,
            tenant_id=principal.tenant_id,
            actor_id=principal.user_id,
            actor_role=principal.primary_role,
            action="remediation.approval.denied",
            target_type="remediation",
            target_id=row.id,
            outcome="denied",
            request_id=getattr(request.state, "request_id", "req"),
            detail={"reason": str(exc)},
        )
        await session.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    row.state = proposal.state
    row.approver_id = proposal.approver_id
    row.approved_at = proposal.approved_at
    row.approval_expires_at = proposal.approval_expires_at

    await record_audit_event(
        session,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.primary_role,
        action="remediation.approved",
        target_type="remediation",
        target_id=row.id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "req"),
        detail={"approval_expires_at": row.approval_expires_at.isoformat() if row.approval_expires_at else ""},
    )
    await session.commit()
    return {
        "id": row.id,
        "state": row.state,
        "approver_id": row.approver_id,
        "approval_expires_at": row.approval_expires_at.isoformat() if row.approval_expires_at else None,
    }


@app.post("/api/v1/remediations/{remediation_id}/execute")
async def execute_remediation_endpoint(
    remediation_id: str,
    body: RemediationExecuteRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_permission("remediations:execute")),
    session: AsyncCompatSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    res = await session.execute(
        select(RemediationPlanModel).where(
            RemediationPlanModel.id == remediation_id,
            RemediationPlanModel.tenant_id == principal.tenant_id,
        )
    )
    row = res.scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remediation plan not found.")

    approved_at = row.approved_at
    if approved_at and approved_at.tzinfo is None:
        approved_at = approved_at.replace(tzinfo=timezone.utc)
    expires_at = row.approval_expires_at
    if expires_at and expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    proposal = RemediationProposal(
        remediation_id=row.id,
        tenant_id=row.tenant_id,
        requester_id=row.requester_id,
        title=row.title,
        provider=row.provider,
        domain=row.domain,
        target_host=row.target_host,
        target_identity_id=row.target_identity_id,
        action_type=row.action_type,
        state=row.state,
        evidence_id=row.evidence_id,
        evidence_observed_at=utcnow(),
        rollback_plan=row.rollback_plan,
        approver_id=row.approver_id,
        approved_at=approved_at,
        approval_expires_at=expires_at,
    )

    try:
        report = execute_remediation_proposal(
            proposal,
            executor_id=principal.user_id,
            dry_run=body.dry_run,
            lab_execution_enabled=settings.lab_execution_enabled,
            allowlisted_targets=settings.allowlisted_targets,
            max_evidence_age_minutes=settings.evidence_max_age_minutes,
        )
    except PermissionError as exc:
        await record_audit_event(
            session,
            tenant_id=principal.tenant_id,
            actor_id=principal.user_id,
            actor_role=principal.primary_role,
            action="remediation.execute.blocked",
            target_type="remediation",
            target_id=row.id,
            outcome="denied",
            request_id=getattr(request.state, "request_id", "req"),
            detail={"reason": str(exc), "dry_run": body.dry_run},
        )
        await session.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    row.state = proposal.state
    session.add(
        ExecutionAttemptModel(
            tenant_id=principal.tenant_id,
            remediation_id=row.id,
            executor_id=principal.user_id,
            mode=report["execution_mode"],
            outcome=report["outcome"],
            gate_checks=report["gate_checks"],
            verification_detail=report["rollback_instructions"],
        )
    )
    await record_audit_event(
        session,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.primary_role,
        action=f"remediation.executed.{report['execution_mode']}",
        target_type="remediation",
        target_id=row.id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "req"),
        detail=report,
    )
    await session.commit()
    return report


@app.get("/api/v1/audit")
async def list_audit_events(
    verify_chain: bool = Query(default=True),
    principal: AuthenticatedPrincipal = Depends(require_permission("audit:read")),
    session: AsyncCompatSession = Depends(get_db_session),
) -> dict[str, Any]:
    await ensure_tenant_bootstrapped(session, principal.tenant_id)
    rows = list(
        (
            await session.execute(
                select(AuditEventModel)
                .where(AuditEventModel.tenant_id == principal.tenant_id)
                .order_by(AuditEventModel.sequence_no.desc())
            )
        )
        .scalars()
        .all()
    )
    integrity = await verify_audit_chain(session, principal.tenant_id) if verify_chain else None
    return {
        "tenant_id": principal.tenant_id,
        "chain_integrity": integrity,
        "items": [
            {
                "id": r.id,
                "sequence_no": r.sequence_no,
                "actor_id": r.actor_id,
                "actor_role": r.actor_role,
                "action": r.action,
                "target_type": r.target_type,
                "target_id": r.target_id,
                "outcome": r.outcome,
                "request_id": r.request_id,
                "detail": r.detail,
                "prev_hash": r.prev_hash,
                "entry_hash": r.entry_hash,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }


@app.get("/api/v1/reports")
async def get_reports_and_exports(
    export_format: str | None = Query(default=None, pattern="^(json|csv)$"),
    dataset: str = Query(default="findings", pattern="^(identities|findings|incidents|audit)$"),
    principal: AuthenticatedPrincipal = Depends(require_permission("reports:read")),
    session: AsyncCompatSession = Depends(get_db_session),
) -> dict[str, Any]:
    await ensure_tenant_bootstrapped(session, principal.tenant_id)
    res_t = await session.execute(select(Tenant).where(Tenant.id == principal.tenant_id))
    tenant = res_t.scalar_one()

    identities = [
        {
            "tenant_id": i.tenant_id,
            "id": i.id,
            "provider": i.provider,
            "source_mode": i.source_mode,
            "principal_name": i.principal_name,
            "tier": i.tier,
            "is_privileged": i.is_privileged,
            "risk_score": i.risk_score,
        }
        for i in (
            await session.execute(
                select(IdentityRecordModel).where(IdentityRecordModel.tenant_id == principal.tenant_id)
            )
        )
        .scalars()
        .all()
    ]
    findings = [
        {
            "tenant_id": f.tenant_id,
            "rule_id": f.rule_id,
            "rule_version": f.rule_version,
            "category": f.category,
            "provider": f.provider,
            "source_mode": f.source_mode,
            "target_display": f.target_display,
            "status": f.status,
            "severity": f.severity,
        }
        for f in (
            await session.execute(
                select(FindingModel).where(FindingModel.tenant_id == principal.tenant_id)
            )
        )
        .scalars()
        .all()
    ]
    incidents = [
        {
            "tenant_id": inc.tenant_id,
            "rule_id": inc.rule_id,
            "title": inc.title,
            "domain": inc.domain,
            "provider": inc.provider,
            "source_mode": inc.source_mode,
            "severity": inc.severity,
            "status": inc.status,
            "mitre_technique_id": inc.mitre_technique_id,
        }
        for inc in (
            await session.execute(
                select(IncidentModel).where(IncidentModel.tenant_id == principal.tenant_id)
            )
        )
        .scalars()
        .all()
    ]
    reviews = [
        {"id": c.id, "name": c.name, "status": c.status}
        for c in (
            await session.execute(
                select(ReviewCampaignModel).where(ReviewCampaignModel.tenant_id == principal.tenant_id)
            )
        )
        .scalars()
        .all()
    ]

    summary = generate_executive_and_posture_report(
        tenant_id=principal.tenant_id,
        tenant_name=tenant.name,
        environment_mode=tenant.environment_mode,
        identities=identities,
        findings=findings,
        incidents=incidents,
        reviews=reviews,
    )

    if export_format:
        dataset_map: dict[str, list[dict[str, Any]]] = {
            "identities": identities,
            "findings": findings,
            "incidents": incidents,
        }
        if dataset == "audit":
            audit_rows = (
                (
                    await session.execute(
                        select(AuditEventModel).where(AuditEventModel.tenant_id == principal.tenant_id)
                    )
                )
                .scalars()
                .all()
            )
            dataset_map["audit"] = [
                {
                    "tenant_id": a.tenant_id,
                    "sequence_no": a.sequence_no,
                    "actor_id": a.actor_id,
                    "action": a.action,
                    "outcome": a.outcome,
                    "entry_hash": a.entry_hash,
                }
                for a in audit_rows
            ]
        export_bundle = export_records_redacted(
            tenant_id=principal.tenant_id,
            export_format=export_format,
            dataset_name=dataset,
            records=dataset_map.get(dataset, findings),
        )
        return {"summary": summary, "export": export_bundle}

    return {"summary": summary}


@app.get("/api/v1/settings")
async def get_tenant_settings(
    principal: AuthenticatedPrincipal = Depends(require_permission("inventory:read")),
    session: AsyncCompatSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    tenant = await ensure_tenant_bootstrapped(session, principal.tenant_id)
    return {
        "tenant_id": tenant.id,
        "tenant_name": tenant.name,
        "environment_mode": tenant.environment_mode,
        "lab_execution_enabled": settings.lab_execution_enabled,
        "allowlisted_targets": settings.allowlisted_targets,
        "connector_kill_switch": tenant.connector_kill_switch,
        "retention": {
            "event_retention_days": tenant.event_retention_days,
            "finding_retention_days": tenant.finding_retention_days,
            "audit_retention_days": tenant.audit_retention_days,
        },
        "current_principal": {
            "user_id": principal.user_id,
            "roles": list(principal.roles),
            "email": principal.email,
        },
    }


@app.post("/api/v1/settings")
async def update_tenant_settings(
    body: TenantSettingsUpdateRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_permission("settings:write")),
    session: AsyncCompatSession = Depends(get_db_session),
) -> dict[str, Any]:
    tenant = await ensure_tenant_bootstrapped(session, principal.tenant_id)
    tenant.event_retention_days = body.event_retention_days
    tenant.finding_retention_days = body.finding_retention_days
    tenant.audit_retention_days = body.audit_retention_days
    tenant.connector_kill_switch = body.connector_kill_switch

    await record_audit_event(
        session,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        actor_role=principal.primary_role,
        action="settings.updated",
        target_type="tenant",
        target_id=tenant.id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "req"),
        detail={
            "event_retention_days": tenant.event_retention_days,
            "connector_kill_switch": tenant.connector_kill_switch,
        },
    )
    await session.commit()
    return {
        "tenant_id": tenant.id,
        "connector_kill_switch": tenant.connector_kill_switch,
        "event_retention_days": tenant.event_retention_days,
        "finding_retention_days": tenant.finding_retention_days,
        "audit_retention_days": tenant.audit_retention_days,
    }
