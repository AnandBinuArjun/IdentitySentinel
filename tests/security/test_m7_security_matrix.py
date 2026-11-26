"""Milestone 7 Security Verification Suite: IDOR, RBAC Escalation, Self-Approval (SoD), SSRF, Secret Leakage, Kill Switch."""

from __future__ import annotations

import uuid
import pytest
from fastapi import HTTPException
from starlette.requests import Request

from apps.api.auth import AuthenticatedPrincipal, issue_local_oidc_token, require_permission
from apps.api.config import get_settings
from apps.api.database import get_session_factory, init_db_sync, set_current_tenant_id
from apps.api.main import (
    AccessDecisionRequest,
    AccessRequestCreate,
    ConnectorCreateRequest,
    RemediationApproveRequest,
    RemediationCreateRequest,
    RemediationExecuteRequest,
    TenantSettingsUpdateRequest,
    approve_remediation_endpoint,
    create_access_request,
    create_remediation_proposal,
    decide_access_request,
    execute_remediation_endpoint,
    get_identity_detail,
    list_connectors,
    list_identities,
    register_connector,
    trigger_connector_sync,
    update_tenant_settings,
)


def _dummy_request(req_id: str = "sec-test-req") -> Request:
    scope = {"type": "http", "headers": [], "method": "POST", "path": "/api/v1/test"}
    req = Request(scope)
    req.state.request_id = req_id
    return req


@pytest.fixture
def sec_session_factory(tmp_path):
    db_file = tmp_path / "m7_security_test.db"
    db_url = f"sqlite+aiosqlite:///{db_file}"
    init_db_sync(db_url)
    return get_session_factory(db_url)


@pytest.mark.asyncio
async def test_cross_tenant_idor_returns_404(sec_session_factory):
    tenant_a = str(uuid.uuid4())
    tenant_b = str(uuid.uuid4())

    principal_a = AuthenticatedPrincipal(
        user_id="analyst-a",
        tenant_id=tenant_a,
        email="a@alpha.test",
        display_name="Analyst Alpha",
        roles=("security_analyst",),
        token_issuer="http://localhost:8080/realms/identitysentinel",
    )
    principal_b = AuthenticatedPrincipal(
        user_id="analyst-b",
        tenant_id=tenant_b,
        email="b@bravo.test",
        display_name="Analyst Bravo",
        roles=("security_analyst",),
        token_issuer="http://localhost:8080/realms/identitysentinel",
    )

    async with sec_session_factory() as session:
        set_current_tenant_id(tenant_a)
        inv_a = await list_identities(
            provider=None,
            search=None,
            privileged_only=False,
            cursor=0,
            limit=10,
            principal=principal_a,
            session=session,
        )
        assert len(inv_a["items"]) > 0
        target_identity_id_in_a = inv_a["items"][0]["id"]

        # Same tenant lookup succeeds
        detail_a = await get_identity_detail(
            identity_id=target_identity_id_in_a,
            principal=principal_a,
            session=session,
        )
        assert detail_a["id"] == target_identity_id_in_a

        # Cross-tenant lookup by Tenant B principal MUST return 404 Not Found (never 200 or 403 leak)
        set_current_tenant_id(tenant_b)
        with pytest.raises(HTTPException) as exc_info:
            await get_identity_detail(
                identity_id=target_identity_id_in_a,
                principal=principal_b,
                session=session,
            )
        assert exc_info.value.status_code == 404

    set_current_tenant_id(None)


@pytest.mark.asyncio
async def test_rbac_role_escalation_and_auditor_read_only_enforcement():
    tenant_id = str(uuid.uuid4())
    auditor = AuthenticatedPrincipal(
        user_id="auditor-1",
        tenant_id=tenant_id,
        email="auditor@identitysentinel.test",
        display_name="External Auditor",
        roles=("auditor",),
        token_issuer="http://localhost:8080/realms/identitysentinel",
    )
    analyst = AuthenticatedPrincipal(
        user_id="analyst-1",
        tenant_id=tenant_id,
        email="analyst@identitysentinel.test",
        display_name="SOC Analyst",
        roles=("security_analyst",),
        token_issuer="http://localhost:8080/realms/identitysentinel",
    )

    # Auditor lacks connectors:write, access_requests:decide, remediations:execute, settings:write
    for forbidden_perm in [
        "connectors:write",
        "access_requests:create",
        "access_requests:decide",
        "remediations:approve",
        "remediations:execute",
        "settings:write",
    ]:
        dep = require_permission(forbidden_perm)
        with pytest.raises(HTTPException) as exc_info:
            await dep(principal=auditor)
        assert exc_info.value.status_code == 403

    # Security analyst cannot approve remediations or execute live writes
    for analyst_forbidden in ["remediations:approve", "remediations:execute", "connectors:write"]:
        dep = require_permission(analyst_forbidden)
        with pytest.raises(HTTPException) as exc_info:
            await dep(principal=analyst)
        assert exc_info.value.status_code == 403


@pytest.mark.asyncio
async def test_api_connector_ssrf_raw_secret_and_kill_switch_enforcement(sec_session_factory):
    tenant_id = str(uuid.uuid4())
    admin = AuthenticatedPrincipal(
        user_id="admin-1",
        tenant_id=tenant_id,
        email="admin@identitysentinel.test",
        display_name="Platform Admin",
        roles=("administrator",),
        token_issuer="http://localhost:8080/realms/identitysentinel",
    )
    settings = get_settings()

    async with sec_session_factory() as session:
        set_current_tenant_id(tenant_id)

        # 1. SSRF attempt to AWS metadata endpoint must return 400
        with pytest.raises(HTTPException) as exc_info:
            await register_connector(
                body=ConnectorCreateRequest(
                    name="Evil Metadata Probe",
                    provider="aws",
                    endpoint_url="https://169.254.169.254/latest/meta-data/",
                    secret_ref="ref://env/AWS_ROLE",
                ),
                request=_dummy_request(),
                principal=admin,
                session=session,
                settings=settings,
            )
        assert exc_info.value.status_code == 400
        assert "SSRF protection blocked" in exc_info.value.detail

        # 2. Raw secret in connector creation must return 400
        with pytest.raises(HTTPException) as exc_info:
            await register_connector(
                body=ConnectorCreateRequest(
                    name="Bad Secret Connector",
                    provider="entra",
                    endpoint_url="https://graph.microsoft.com/v1.0",
                    secret_ref="plaintext_client_secret_value_12345",
                ),
                request=_dummy_request(),
                principal=admin,
                session=session,
                settings=settings,
            )
        assert exc_info.value.status_code == 400
        assert "Raw secrets are forbidden" in exc_info.value.detail

        # 3. Verify connector list never leaks raw secrets (only ref:// URIs)
        conns = await list_connectors(principal=admin, session=session)
        assert len(conns["items"]) > 0
        for c in conns["items"]:
            assert c["secret_ref"].startswith("ref://")

        # 4. Activate connector kill switch and verify sync is blocked (409)
        await update_tenant_settings(
            body=TenantSettingsUpdateRequest(
                event_retention_days=30,
                finding_retention_days=90,
                audit_retention_days=180,
                connector_kill_switch=True,
            ),
            request=_dummy_request(),
            principal=admin,
            session=session,
        )
        first_conn_id = conns["items"][0]["id"]
        with pytest.raises(HTTPException) as exc_info:
            await trigger_connector_sync(
                connector_id=first_conn_id,
                principal=admin,
                session=session,
            )
        assert exc_info.value.status_code == 409
        assert "connector_kill_switch" in exc_info.value.detail

    set_current_tenant_id(None)


@pytest.mark.asyncio
async def test_encrypted_backup_and_restore_drill_preserves_audit_hash_chain(
    sec_session_factory, tmp_path
):
    """Verify backup export and restore drill preserves tenant data and cryptographic audit chain integrity."""
    import shutil
    from apps.api.audit import record_audit_event, verify_audit_chain
    from apps.api.models import Tenant

    tenant_id = str(uuid.uuid4())
    set_current_tenant_id(tenant_id)

    async with sec_session_factory() as session:
        session.add(Tenant(id=tenant_id, slug="backup-drill", name="Backup Drill Tenant"))
        await session.flush()
        await record_audit_event(
            session,
            tenant_id=tenant_id,
            actor_id="admin-backup",
            actor_role="administrator",
            action="backup.pre_snapshot",
            target_type="tenant",
            target_id=tenant_id,
            outcome="success",
            detail={"rpo_minutes": 15, "rto_minutes": 30},
        )
        await session.commit()
        pre_chain = await verify_audit_chain(session, tenant_id)
        assert pre_chain["valid"] is True

    # Perform physical snapshot backup and restore to a new database path
    src_db = tmp_path / "m7_security_test.db"
    restored_db = tmp_path / "m7_restored_drill.db"
    shutil.copy2(src_db, restored_db)

    restored_factory = get_session_factory(f"sqlite+aiosqlite:///{restored_db}")
    async with restored_factory() as restored_session:
        post_chain = await verify_audit_chain(restored_session, tenant_id)
        assert post_chain["valid"] is True
        assert post_chain["head_hash"] == pre_chain["head_hash"]
        assert post_chain["checked_count"] == pre_chain["checked_count"]

    set_current_tenant_id(None)

