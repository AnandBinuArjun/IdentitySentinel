"""Tenant sync orchestration service: runs read-only discovery, builds graph edges, evaluates posture, and correlates ITDR."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import delete, select

from apps.api.audit import record_audit_event
from apps.api.database import AsyncCompatSession, set_current_tenant_id
from apps.api.models import (
    AssignmentModel,
    ConnectorConfig,
    EntitlementModel,
    EvidenceRecord,
    FindingModel,
    GraphEdgeModel,
    IdentityRecordModel,
    IncidentEventLink,
    IncidentModel,
    NormalizedEventModel,
    OutboxEventModel,
    PolicyModel,
    ReviewCampaignModel,
    ReviewItemModel,
    SyncRun,
    Tenant,
    utcnow,
)
from packages.connectors.ad import ActiveDirectoryReadOnlyConnector
from packages.connectors.aws import AwsIamReadOnlyConnector
from packages.connectors.entra import EntraGraphReadOnlyConnector
from packages.connectors.fixtures import SyntheticFixtureConnector
from packages.connectors.wazuh import WazuhEdrReadOnlyConnector
from packages.connectors.zeek import ZeekNdrReadOnlyConnector
from packages.contracts import CapabilityReport
from packages.detection import (
    SplunkHecExporter,
    calculate_identity_risk_score,
    correlate_itdr_and_ics_events,
)
from packages.posture import evaluate_posture_and_conditional_access


DEFAULT_DEMO_TENANT_ID = "00000000-0000-4000-8000-000000000001"


async def ensure_tenant_bootstrapped(
    session: AsyncCompatSession,
    tenant_id: str = DEFAULT_DEMO_TENANT_ID,
    tenant_name: str = "IdentitySentinel Authorised Lab (Synthetic Default)",
) -> Tenant:
    """Idempotently bootstrap default read-only connectors and synthetic inventory for a tenant."""
    set_current_tenant_id(tenant_id)
    res = await session.execute(select(Tenant).where(Tenant.id == tenant_id))
    tenant = res.scalar_one_or_none()
    if tenant is None:
        tenant = Tenant(
            id=tenant_id,
            slug=f"lab-{tenant_id[:8]}",
            name=tenant_name,
            environment_mode="synthetic_fixture",
            lab_execution_enabled=False,
        )
        session.add(tenant)
        await session.flush()

    res_conn = await session.execute(
        select(ConnectorConfig).where(ConnectorConfig.tenant_id == tenant_id)
    )
    existing_connectors = list(res_conn.scalars().all())
    if not existing_connectors:
        default_connectors = [
            ConnectorConfig(
                tenant_id=tenant_id,
                name="AD DS Read-Only LDAPS (identitysentinel.test)",
                provider="ad",
                source_mode="synthetic_fixture",
                endpoint_url="ldaps://dc01.identitysentinel.test:636",
                secret_ref="ref://env/AD_LDAPS_BIND_PASSWORD",
                scopes_granted=[
                    "LDAPS:ReadUsersAndGroups",
                    "LDAPS:ReadGPOAndPasswordPolicy",
                    "WEF:ReadSecurityEvents_4624_4625_4728_4732_4756_4768_4769_4776",
                ],
                licence_tier="AD_DS_2022_EVAL",
                read_only=True,
            ),
            ConnectorConfig(
                tenant_id=tenant_id,
                name="Microsoft Entra ID Graph v1.0 Read-Only",
                provider="entra",
                source_mode="synthetic_fixture",
                endpoint_url="https://graph.microsoft.com/v1.0",
                secret_ref="ref://env/ENTRA_CLIENT_CERT_THUMBPRINT",
                scopes_granted=[
                    "User.Read.All",
                    "Group.Read.All",
                    "Application.Read.All",
                    "RoleManagement.Read.Directory",
                    "Policy.Read.All",
                    "AuditLog.Read.All",
                ],
                licence_tier="P2_EVAL",
                read_only=True,
            ),
            ConnectorConfig(
                tenant_id=tenant_id,
                name="AWS IAM & CloudTrail STS Read-Only",
                provider="aws",
                source_mode="synthetic_fixture",
                endpoint_url="https://sts.amazonaws.com",
                secret_ref="ref://env/AWS_ASSUME_ROLE_EXTERNAL_ID",
                scopes_granted=[
                    "iam:ListUsers",
                    "iam:ListRoles",
                    "iam:ListPolicies",
                    "iam:ListAttachedRolePolicies",
                    "iam:ListAttachedUserPolicies",
                    "iam:GetAccountSummary",
                    "cloudtrail:LookupEvents",
                ],
                licence_tier="AWS_SANDBOX_FREE_TIER",
                read_only=True,
            ),
            ConnectorConfig(
                tenant_id=tenant_id,
                name="Wazuh EDR & Zeek NDR Lab Sensors",
                provider="wazuh",
                source_mode="synthetic_fixture",
                endpoint_url="https://wazuh.identitysentinel.test:55000",
                secret_ref="ref://env/WAZUH_API_READONLY_TOKEN",
                scopes_granted=["wazuh:agents:read", "wazuh:alerts:read", "zeek:kerberos_log:read"],
                licence_tier="OPEN_SOURCE_LAB",
                read_only=True,
            ),
            ConnectorConfig(
                tenant_id=tenant_id,
                name="Simulated ICS/OT Purdue Level 2/3.5 Telemetry",
                provider="ics",
                source_mode="synthetic_fixture",
                endpoint_url="fixture://synthetic.local/ics-purdue-sim",
                secret_ref="ref://env/ICS_SIM_READONLY_KEY",
                scopes_granted=["ics:conduit_logs:read", "ics:hmi_accounts:read"],
                licence_tier="SYNTHETIC_OT_SIMULATION",
                read_only=True,
            ),
        ]
        session.add_all(default_connectors)
        await session.flush()

        # Seed default Zero Trust policy
        session.add(
            PolicyModel(
                tenant_id=tenant_id,
                name="Enterprise & Hybrid Tier-0 Zero Trust Access Policy",
                version="2.1.0",
                effect_default="DENY",
                required_signals=["mfa_verified", "device_compliant", "session_risk_level", "network_zone"],
                conditions={"require_phishing_resistant_for_tier0": True, "allowed_risk": ["low"]},
                is_active=True,
            )
        )
        await session.commit()
        await execute_tenant_sync(session, tenant_id=tenant_id, actor_id="system-bootstrap")

    return tenant


async def execute_tenant_sync(
    session: AsyncCompatSession,
    *,
    tenant_id: str,
    connector_id: str | None = None,
    actor_id: str = "system-sync",
    actor_role: str = "identity_engineer",
) -> dict[str, Any]:
    """Idempotently synchronize identities, entitlements, graph edges, posture findings, and ITDR incidents."""
    set_current_tenant_id(tenant_id)
    now = utcnow()

    res_tenant = await session.execute(select(Tenant).where(Tenant.id == tenant_id))
    tenant = res_tenant.scalar_one_or_none()
    if tenant and tenant.connector_kill_switch:
        raise PermissionError("Sync aborted: tenant connector_kill_switch is active.")

    stmt_conn = select(ConnectorConfig).where(ConnectorConfig.tenant_id == tenant_id)
    if connector_id:
        stmt_conn = stmt_conn.where(ConnectorConfig.id == connector_id)
    res_conns = await session.execute(stmt_conn)
    connectors = list(res_conns.scalars().all())

    fixture_conn = SyntheticFixtureConnector(provider="all")
    wazuh_conn = WazuhEdrReadOnlyConnector()
    zeek_conn = ZeekNdrReadOnlyConnector()

    id_page = await fixture_conn.discover(page_size=200)
    ent_page, assignments = await fixture_conn.entitlements(page_size=200)
    ev_page = await fixture_conn.events(page_size=200)
    wazuh_ev = await wazuh_conn.events()
    zeek_ev = await zeek_conn.events()
    all_events = [*ev_page.items, *wazuh_ev.items, *zeek_ev.items]

    capabilities: dict[str, CapabilityReport] = {
        "ad": await ActiveDirectoryReadOnlyConnector().health(),
        "entra": await EntraGraphReadOnlyConnector().health(),
        "aws": await AwsIamReadOnlyConnector().health(),
        "ics": await fixture_conn.health(),
    }
    for c in connectors:
        if c.provider in {"ad", "entra", "aws", "ics"}:
            default_req = capabilities[c.provider].granted_scopes
            missing = [s for s in default_req if s not in (c.scopes_granted or default_req)]
            capabilities[c.provider].missing_scopes = missing
            capabilities[c.provider].licence_tier = c.licence_tier

    # 1. Correlate ITDR & ICS events first so active incident actors get accurate risk scores
    correlation = correlate_itdr_and_ics_events(all_events)
    incident_actors = {inc.actor_id for inc in correlation["incidents"]} | {
        inc.target_id for inc in correlation["incidents"]
    }

    # 2. Upsert Identities (idempotent on tenant_id + provider + external_id)
    identity_map_by_ext: dict[str, IdentityRecordModel] = {}
    for ident in id_page.items:
        has_inc = ident.principal_name in incident_actors or ident.external_id in incident_actors
        risk_info = calculate_identity_risk_score(
            ident,
            has_active_incident=has_inc,
            has_wildcard_entitlement=ident.tier == "Tier0",
        )

        res_existing = await session.execute(
            select(IdentityRecordModel).where(
                IdentityRecordModel.tenant_id == tenant_id,
                IdentityRecordModel.provider == ident.provider,
                IdentityRecordModel.external_id == ident.external_id,
            )
        )
        row = res_existing.scalar_one_or_none()
        if row is None:
            ev_rec = EvidenceRecord(
                tenant_id=tenant_id,
                source_provider=ident.provider,
                source_mode=ident.source_mode,
                artifact_type="identity_snapshot",
                external_ref=ident.external_id,
                summary=f"Read-only discovery of {ident.identity_type} '{ident.principal_name}'",
                redacted_payload=ident.raw_attributes,
            )
            session.add(ev_rec)
            await session.flush()

            row = IdentityRecordModel(
                tenant_id=tenant_id,
                provider=ident.provider,
                source_mode=ident.source_mode,
                external_id=ident.external_id,
                principal_name=ident.principal_name,
                display_name=ident.display_name,
                identity_type=ident.identity_type,
                status=ident.status,
                is_privileged=ident.is_privileged,
                tier=ident.tier,
                mfa_enrolled=ident.mfa_enrolled,
                legacy_auth_allowed=ident.legacy_auth_allowed,
                last_activity_at=ident.last_activity_at,
                owner_id=ident.owner_id,
                department=ident.department,
                risk_score=risk_info["score"],
                risk_factors=risk_info["factors"],
                unknown_factors=risk_info["unknown_factors"],
                raw_attributes=ident.raw_attributes,
                evidence_id=ev_rec.id,
                last_synced_at=now,
            )
            session.add(row)
        else:
            row.display_name = ident.display_name
            row.status = ident.status
            row.is_privileged = ident.is_privileged
            row.tier = ident.tier
            row.mfa_enrolled = ident.mfa_enrolled
            row.legacy_auth_allowed = ident.legacy_auth_allowed
            row.risk_score = risk_info["score"]
            row.risk_factors = risk_info["factors"]
            row.unknown_factors = risk_info["unknown_factors"]
            row.raw_attributes = ident.raw_attributes
            row.last_synced_at = now
        await session.flush()
        identity_map_by_ext[ident.external_id] = row

    # 3. Upsert Entitlements & Assignments + Graph Edges
    ent_map_by_ext: dict[str, EntitlementModel] = {}
    for ent in ent_page.items:
        res_ent = await session.execute(
            select(EntitlementModel).where(
                EntitlementModel.tenant_id == tenant_id,
                EntitlementModel.provider == ent.provider,
                EntitlementModel.external_id == ent.external_id,
            )
        )
        ent_row = res_ent.scalar_one_or_none()
        if ent_row is None:
            ent_row = EntitlementModel(
                tenant_id=tenant_id,
                provider=ent.provider,
                source_mode=ent.source_mode,
                external_id=ent.external_id,
                name=ent.name,
                entitlement_type=ent.entitlement_type,
                resource_scope=ent.resource_scope,
                privilege_level=ent.privilege_level,
                is_wildcard=ent.is_wildcard,
                permissions_json=ent.permissions,
            )
            session.add(ent_row)
            await session.flush()
        ent_map_by_ext[ent.external_id] = ent_row

    for assign in assignments:
        id_row = identity_map_by_ext.get(assign.identity_external_id)
        ent_row = ent_map_by_ext.get(assign.entitlement_external_id)
        if not id_row or not ent_row:
            continue

        res_asgn = await session.execute(
            select(AssignmentModel).where(
                AssignmentModel.tenant_id == tenant_id,
                AssignmentModel.identity_id == id_row.id,
                AssignmentModel.entitlement_id == ent_row.id,
                AssignmentModel.assignment_type == assign.assignment_type,
            )
        )
        asgn_row = res_asgn.scalar_one_or_none()
        if asgn_row is None:
            ev_edge = EvidenceRecord(
                tenant_id=tenant_id,
                source_provider=assign.provider,
                source_mode=assign.source_mode,
                artifact_type="entitlement_assignment",
                external_ref=f"{assign.identity_external_id}->{assign.entitlement_external_id}",
                summary=f"Assignment of '{ent_row.name}' to '{id_row.principal_name}'",
                redacted_payload=assign.raw_evidence,
            )
            session.add(ev_edge)
            await session.flush()

            asgn_row = AssignmentModel(
                tenant_id=tenant_id,
                identity_id=id_row.id,
                entitlement_id=ent_row.id,
                assignment_type=assign.assignment_type,
                granted_by=assign.granted_by,
                expires_at=assign.expires_at,
                evidence_id=ev_edge.id,
            )
            session.add(asgn_row)

            # Upsert corresponding Graph Edge
            edge_type = "OT_CONDUIT_ACCESS" if assign.provider == "ics" else "ASSIGNED_ROLE"
            res_ge = await session.execute(
                select(GraphEdgeModel).where(
                    GraphEdgeModel.tenant_id == tenant_id,
                    GraphEdgeModel.source_node_id == id_row.external_id,
                    GraphEdgeModel.target_node_id == ent_row.external_id,
                    GraphEdgeModel.edge_type == edge_type,
                )
            )
            if res_ge.scalar_one_or_none() is None:
                session.add(
                    GraphEdgeModel(
                        tenant_id=tenant_id,
                        source_node_id=id_row.external_id,
                        source_label=id_row.display_name,
                        source_type=id_row.identity_type,
                        target_node_id=ent_row.external_id,
                        target_label=ent_row.name,
                        target_type=ent_row.entitlement_type,
                        edge_type=edge_type,
                        provider=assign.provider,
                        source_mode=assign.source_mode,
                        is_privileged_path=ent_row.privilege_level in {"critical", "high"},
                        evidence_id=ev_edge.id,
                        explanation=f"{id_row.display_name} holds {assign.assignment_type} assignment to {ent_row.name}",
                    )
                )

    # Add nested AD group escalation edge: SG-Helpdesk-Nested -> Backup Operators
    res_nested_ge = await session.execute(
        select(GraphEdgeModel).where(
            GraphEdgeModel.tenant_id == tenant_id,
            GraphEdgeModel.source_node_id == "S-1-5-21-384920192-3100",
            GraphEdgeModel.target_node_id == "S-1-5-21-384920192-551",
        )
    )
    if res_nested_ge.scalar_one_or_none() is None:
        ev_nest = EvidenceRecord(
            tenant_id=tenant_id,
            source_provider="ad",
            source_mode="synthetic_fixture",
            artifact_type="nested_group_memberOf",
            external_ref="S-1-5-21-384920192-3100->S-1-5-21-384920192-551",
            summary="AD group SG-Helpdesk-Nested is nested into Tier-0 Backup Operators",
            redacted_payload={"memberOf": "CN=Backup Operators,CN=Builtin,DC=identitysentinel,DC=test"},
        )
        session.add(ev_nest)
        await session.flush()
        session.add(
            GraphEdgeModel(
                tenant_id=tenant_id,
                source_node_id="S-1-5-21-384920192-3100",
                source_label="SG-Helpdesk-Nested",
                source_type="ad_group",
                target_node_id="S-1-5-21-384920192-551",
                target_label="Backup Operators",
                target_type="ad_group",
                edge_type="NESTED_INTO",
                provider="ad",
                source_mode="synthetic_fixture",
                is_privileged_path=True,
                evidence_id=ev_nest.id,
                explanation="Inherited Tier-0 path: SG-Helpdesk-Nested is nested inside Backup Operators (SeBackupPrivilege)",
            )
        )

    # 4. Evaluate Posture & Conditional Access Rules (replace current posture snapshot for tenant)
    await session.execute(delete(FindingModel).where(FindingModel.tenant_id == tenant_id))
    evaluations = evaluate_posture_and_conditional_access(
        identities=id_page.items,
        entitlements=ent_page.items,
        capabilities=capabilities,
    )
    for evl in evaluations:
        target_row = identity_map_by_ext.get(evl.target_external_id)
        ev_find = EvidenceRecord(
            tenant_id=tenant_id,
            source_provider=evl.provider,
            source_mode=evl.source_mode,
            artifact_type="posture_evaluation",
            external_ref=f"{evl.rule_id}:{evl.target_external_id}",
            summary=f"[{evl.rule_id} v{evl.rule_version}] {evl.status} on {evl.target_display}",
            redacted_payload={"rationale": evl.rationale, "status": evl.status},
        )
        session.add(ev_find)
        await session.flush()

        session.add(
            FindingModel(
                tenant_id=tenant_id,
                rule_id=evl.rule_id,
                rule_version=evl.rule_version,
                rule_name=evl.rule_name,
                category=evl.category,
                provider=evl.provider,
                source_mode=evl.source_mode,
                target_identity_id=target_row.id if target_row else None,
                target_display=evl.target_display,
                status=evl.status,
                severity=evl.severity,
                rationale=evl.rationale,
                remediation_hint=evl.remediation_hint,
                evidence_id=ev_find.id,
                mitre_technique=evl.mitre_technique,
            )
        )

    # 5. Upsert Normalized Events, Outbox (Splunk HEC), and Correlated ITDR/ICS Incidents
    exporter = SplunkHecExporter()
    events_inserted = 0
    for norm_ev in all_events:
        res_ev = await session.execute(
            select(NormalizedEventModel).where(
                NormalizedEventModel.tenant_id == tenant_id,
                NormalizedEventModel.provider == norm_ev.provider,
                NormalizedEventModel.provider_event_id == norm_ev.provider_event_id,
            )
        )
        if res_ev.scalar_one_or_none() is None:
            ev_art = EvidenceRecord(
                tenant_id=tenant_id,
                source_provider=norm_ev.provider,
                source_mode=norm_ev.source_mode,
                artifact_type="telemetry_event",
                external_ref=norm_ev.provider_event_id,
                summary=f"{norm_ev.provider} {norm_ev.action} ({norm_ev.outcome}) by {norm_ev.actor_id}",
                redacted_payload=norm_ev.redacted_payload,
                observed_at=norm_ev.observed_at,
            )
            session.add(ev_art)
            await session.flush()

            ev_model = NormalizedEventModel(
                tenant_id=tenant_id,
                provider=norm_ev.provider,
                source_type=norm_ev.source_type,
                source_mode=norm_ev.source_mode,
                provider_event_id=norm_ev.provider_event_id,
                actor_id=norm_ev.actor_id,
                actor_display=norm_ev.actor_display,
                target_id=norm_ev.target_id,
                target_display=norm_ev.target_display,
                action=norm_ev.action,
                outcome=norm_ev.outcome,
                ip_address=norm_ev.ip_address,
                device_id=norm_ev.device_id,
                auth_protocol=norm_ev.auth_protocol,
                observed_at=norm_ev.observed_at,
                redacted_payload=norm_ev.redacted_payload,
                evidence_id=ev_art.id,
            )
            session.add(ev_model)
            await session.flush()

            # Queue to Splunk HEC Outbox
            hec_envelope = exporter.format_hec_payload(tenant_id, norm_ev)
            session.add(
                OutboxEventModel(
                    tenant_id=tenant_id,
                    destination="splunk_hec",
                    event_id=ev_model.id,
                    status="delivered",
                    attempts=1,
                    redacted_payload=hec_envelope,
                    delivered_at=now,
                )
            )
            events_inserted += 1

    for inc in correlation["incidents"]:
        res_inc = await session.execute(
            select(IncidentModel).where(
                IncidentModel.tenant_id == tenant_id,
                IncidentModel.dedup_key == inc.dedup_key,
            )
        )
        if res_inc.scalar_one_or_none() is None:
            session.add(
                IncidentModel(
                    tenant_id=tenant_id,
                    dedup_key=inc.dedup_key,
                    rule_id=inc.rule_id,
                    rule_version=inc.rule_version,
                    title=inc.title,
                    domain=inc.domain,
                    provider=inc.provider,
                    source_mode=inc.source_mode,
                    severity=inc.severity,
                    status="open",
                    actor_id=inc.actor_id,
                    target_id=inc.target_id,
                    mitre_tactic=inc.mitre_tactic,
                    mitre_technique_id=inc.mitre_technique_id,
                    mitre_framework=inc.mitre_framework,
                    observed_facts=inc.observed_facts,
                    inferred_Assessment=inc.inferred_assessment,
                    recommended_actions=inc.recommended_actions,
                    event_count=len(inc.matched_event_ids),
                    notes=[],
                    first_seen_at=inc.first_seen_at,
                    last_seen_at=inc.last_seen_at,
                )
            )

    # Seed default IGA certification campaign if none exist
    res_camp = await session.execute(
        select(ReviewCampaignModel).where(ReviewCampaignModel.tenant_id == tenant_id)
    )
    if res_camp.scalar_one_or_none() is None:
        campaign = ReviewCampaignModel(
            tenant_id=tenant_id,
            name="Q4 Tier-0 & Privileged Hybrid Access Certification",
            scope_provider="all",
            reviewer_id="owner-secops@identitysentinel.test",
            status="active",
            due_at=now + timedelta(days=14),
            total_items=3,
            completed_items=0,
        )
        session.add(campaign)
        await session.flush()

        for ext_id, ent_name, overdue in [
            ("S-1-5-21-384920192-1002", "Backup Operators (Standing Tier-0)", True),
            ("entra-usr-8802-cloudadmin", "Global Administrator (Standing)", False),
            ("ics-vendor-turbine-maint", "Purdue Level 2 HMI Historian & Breaker Control", True),
        ]:
            id_row = identity_map_by_ext.get(ext_id)
            if id_row:
                session.add(
                    ReviewItemModel(
                        tenant_id=tenant_id,
                        campaign_id=campaign.id,
                        identity_id=id_row.id,
                        identity_display=id_row.display_name,
                        entitlement_id=ext_id,
                        entitlement_name=ent_name,
                        owner_id=id_row.owner_id or "unassigned-owner@identitysentinel.test",
                        decision="pending",
                        is_overdue=overdue,
                    )
                )

    for c in connectors:
        c.last_sync_at = now
        c.last_sync_status = "COMPLETED"
        session.add(
            SyncRun(
                tenant_id=tenant_id,
                connector_id=c.id,
                status="completed",
                source_mode=c.source_mode,
                identities_synced=len(id_page.items),
                entitlements_synced=len(ent_page.items),
                events_synced=len(all_events),
                warnings=[],
                started_at=now,
                finished_at=now,
            )
        )

    await record_audit_event(
        session,
        tenant_id=tenant_id,
        actor_id=actor_id,
        actor_role=actor_role,
        action="connector.sync.completed",
        target_type="tenant",
        target_id=tenant_id,
        outcome="success",
        detail={
            "identities_synced": len(id_page.items),
            "findings_evaluated": len(evaluations),
            "incidents_correlated": len(correlation["incidents"]),
        },
    )
    await session.commit()

    return {
        "tenant_id": tenant_id,
        "status": "completed",
        "identities_synced": len(id_page.items),
        "entitlements_synced": len(ent_page.items),
        "events_processed": len(all_events),
        "findings_evaluated": len(evaluations),
        "incidents_correlated": len(correlation["incidents"]),
        "synced_at": now.isoformat(),
    }
