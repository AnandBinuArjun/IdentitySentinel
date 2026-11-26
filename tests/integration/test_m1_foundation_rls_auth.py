"""Milestone 1 Foundation verification tests: OIDC JWT, RBAC, Tenant RLS isolation, Pool Reuse, Audit Chain."""

from __future__ import annotations

import asyncio
import uuid
import pytest
from fastapi import HTTPException
from sqlalchemy import select

from apps.api.audit import record_audit_event, verify_audit_chain
from apps.api.auth import (
    clear_jwks_keys,
    issue_local_oidc_token,
    register_jwks_key,
    verify_oidc_token,
)
from apps.api.database import (
    get_current_tenant_id,
    get_session_factory,
    init_db_sync,
    set_current_tenant_id,
)
from apps.api.models import IdentityRecordModel, Tenant


@pytest.fixture
def test_db_factory(tmp_path):
    db_file = tmp_path / "m1_foundation_test.db"
    db_url = f"sqlite+aiosqlite:///{db_file}"
    init_db_sync(db_url)
    factory = get_session_factory(db_url)
    return factory


@pytest.mark.asyncio
async def test_oidc_token_validation_and_jwks_rotation():
    clear_jwks_keys()
    tenant_id = str(uuid.uuid4())

    # 1. Valid token
    token = issue_local_oidc_token(
        user_id="user-analyst-1",
        tenant_id=tenant_id,
        roles=["security_analyst"],
    )
    principal = verify_oidc_token(token)
    assert principal.user_id == "user-analyst-1"
    assert principal.tenant_id == tenant_id
    assert principal.has_permission("incidents:write")
    assert not principal.has_permission("connectors:write")

    # 2. Expired token must fail closed (401)
    expired_token = issue_local_oidc_token(
        user_id="user-analyst-1",
        tenant_id=tenant_id,
        roles=["security_analyst"],
        expires_in_seconds=-120,
    )
    with pytest.raises(HTTPException) as exc_info:
        verify_oidc_token(expired_token)
    assert exc_info.value.status_code == 401

    # 3. Wrong audience must fail closed (401)
    bad_aud_token = issue_local_oidc_token(
        user_id="user-analyst-1",
        tenant_id=tenant_id,
        roles=["security_analyst"],
        audience="wrong-audience",
    )
    with pytest.raises(HTTPException) as exc_info:
        verify_oidc_token(bad_aud_token)
    assert exc_info.value.status_code == 401

    # 4. Wrong issuer must fail closed (401)
    bad_iss_token = issue_local_oidc_token(
        user_id="user-analyst-1",
        tenant_id=tenant_id,
        roles=["security_analyst"],
        issuer="https://evil.idp.example.com",
    )
    with pytest.raises(HTTPException) as exc_info:
        verify_oidc_token(bad_iss_token)
    assert exc_info.value.status_code == 401

    # 5. JWKS key rotation by kid
    register_jwks_key("rotated-kid-2026", "rotated-secret-key-2026-value")
    rotated_token = issue_local_oidc_token(
        user_id="user-eng-1",
        tenant_id=tenant_id,
        roles=["identity_engineer"],
        kid="rotated-kid-2026",
        signing_key="rotated-secret-key-2026-value",
    )
    rotated_principal = verify_oidc_token(rotated_token)
    assert rotated_principal.user_id == "user-eng-1"

    # Unknown kid when JWKS store is active must be rejected
    unknown_kid_token = issue_local_oidc_token(
        user_id="user-eng-1",
        tenant_id=tenant_id,
        roles=["identity_engineer"],
        kid="unregistered-kid",
        signing_key="rotated-secret-key-2026-value",
    )
    with pytest.raises(HTTPException) as exc_info:
        verify_oidc_token(unknown_kid_token)
    assert exc_info.value.status_code == 401
    clear_jwks_keys()


@pytest.mark.asyncio
async def test_multi_tenant_rls_isolation_and_pool_reuse(test_db_factory):
    tenant_a_id = str(uuid.uuid4())
    tenant_b_id = str(uuid.uuid4())

    set_current_tenant_id(None)
    async with test_db_factory() as session:
        session.add_all(
            [
                Tenant(id=tenant_a_id, slug="tenant-alpha", name="Tenant Alpha Lab"),
                Tenant(id=tenant_b_id, slug="tenant-bravo", name="Tenant Bravo Lab"),
            ]
        )
        await session.commit()

    # Bind Tenant A context and insert an identity
    set_current_tenant_id(tenant_a_id)
    async with test_db_factory() as session:
        ident_a = IdentityRecordModel(
            tenant_id=tenant_a_id,
            provider="ad",
            external_id="S-1-5-21-1001",
            principal_name="alice.admin@alpha.test",
            display_name="Alice Admin (Alpha)",
            identity_type="user",
            is_privileged=True,
        )
        session.add(ident_a)
        await session.commit()
        ident_a_id = ident_a.id

    # Bind Tenant B context using the same session factory/pool and insert an identity
    set_current_tenant_id(tenant_b_id)
    async with test_db_factory() as session:
        ident_b = IdentityRecordModel(
            tenant_id=tenant_b_id,
            provider="entra",
            external_id="entra-uid-2002",
            principal_name="bob.ops@bravo.test",
            display_name="Bob Ops (Bravo)",
            identity_type="user",
            is_privileged=False,
        )
        session.add(ident_b)
        await session.commit()

        # Querying all identities while in Tenant B context MUST NEVER return Tenant A records
        res_b = await session.execute(select(IdentityRecordModel))
        rows_b = list(res_b.scalars().all())
        assert len(rows_b) == 1
        assert rows_b[0].principal_name == "bob.ops@bravo.test"

        # Direct primary key lookup of Tenant A's identity from Tenant B MUST return None (404 semantics)
        res_cross = await session.execute(
            select(IdentityRecordModel).where(IdentityRecordModel.id == ident_a_id)
        )
        assert res_cross.scalar_one_or_none() is None

        # Attempting to write a row tagged with Tenant A while in Tenant B context MUST raise PermissionError
        with pytest.raises(PermissionError):
            forged = IdentityRecordModel(
                tenant_id=tenant_a_id,
                provider="aws",
                external_id="arn:aws:iam::111122223333:role/Forged",
                principal_name="forged",
                display_name="Forged Cross-Tenant Row",
                identity_type="iam_role",
            )
            session.add(forged)
            await session.flush()
        await session.rollback()

    # Switch back to Tenant A on pooled connection and confirm only Tenant A data is visible
    set_current_tenant_id(tenant_a_id)
    async with test_db_factory() as session:
        res_a = await session.execute(select(IdentityRecordModel))
        rows_a = list(res_a.scalars().all())
        assert len(rows_a) == 1
        assert rows_a[0].principal_name == "alice.admin@alpha.test"

    set_current_tenant_id(None)


@pytest.mark.asyncio
async def test_append_only_audit_hash_chain_and_redaction(test_db_factory):
    tenant_id = str(uuid.uuid4())
    set_current_tenant_id(tenant_id)

    async with test_db_factory() as session:
        session.add(Tenant(id=tenant_id, slug="tenant-audit", name="Tenant Audit Lab"))
        await session.commit()

        ev1 = await record_audit_event(
            session,
            tenant_id=tenant_id,
            actor_id="admin-1",
            actor_role="administrator",
            action="connector.register",
            target_type="connector",
            target_id="conn-ad-01",
            outcome="success",
            detail={
                "endpoint": "ldaps://dc01.identitysentinel.test:636",
                "secret_ref": "ref://env/AD_BIND_SECRET",
                "raw_password": "SuperSecretValueShouldBeRedacted!",
            },
        )
        assert ev1.sequence_no == 1
        assert ev1.prev_hash == "GENESIS"
        assert ev1.detail["raw_password"] == "[REDACTED]"
        assert ev1.detail["secret_ref"] == "ref://env/AD_BIND_SECRET"

        ev2 = await record_audit_event(
            session,
            tenant_id=tenant_id,
            actor_id="eng-1",
            actor_role="identity_engineer",
            action="connector.sync",
            target_type="connector",
            target_id="conn-ad-01",
            outcome="success",
            detail={"identities_synced": 24},
        )
        assert ev2.sequence_no == 2
        assert ev2.prev_hash == ev1.entry_hash
        await session.commit()

        verification = await verify_audit_chain(session, tenant_id)
        assert verification["valid"] is True
        assert verification["checked_count"] == 2

        # Simulate tampering with ev1 detail in memory/storage and verify detection
        ev1.outcome = "tampered_outcome"
        await session.commit()

        tamper_check = await verify_audit_chain(session, tenant_id)
        assert tamper_check["valid"] is False
        assert tamper_check["broken_at_sequence"] == 1

    set_current_tenant_id(None)
