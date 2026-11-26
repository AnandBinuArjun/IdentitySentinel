"""Milestone 2 verification tests: AD/Entra/AWS connectors, idempotent pagination, UNKNOWN semantics, and cycle-safe graph."""

from __future__ import annotations

import pytest

from packages.connectors.ad import ActiveDirectoryReadOnlyConnector
from packages.connectors.aws import AwsIamReadOnlyConnector
from packages.connectors.base import validate_connector_endpoint, validate_secret_reference
from packages.connectors.entra import EntraGraphReadOnlyConnector
from packages.connectors.fixtures import (
    SyntheticFixtureConnector,
    get_synthetic_entitlements_and_assignments,
    get_synthetic_identities,
)
from packages.identity_graph import GraphEdge, IdentityGraphEngine
from packages.posture import evaluate_posture_and_conditional_access


@pytest.mark.asyncio
async def test_connector_read_only_ssrf_and_secret_ref_guardrails():
    # 1. Raw secrets must be rejected
    with pytest.raises(ValueError, match="Raw secrets are forbidden"):
        validate_secret_reference("SuperSecretPlaintextPassword123!")

    # 2. Insecure plain LDAP or HTTP schemes must be rejected
    with pytest.raises(ValueError, match="requires LDAPS"):
        ActiveDirectoryReadOnlyConnector(endpoint_url="ldap://dc01.identitysentinel.test:389")

    with pytest.raises(ValueError, match="Disallowed connector transport scheme"):
        validate_connector_endpoint("http://graph.microsoft.com/v1.0")

    # 3. Non-allowlisted SSRF targets (including cloud metadata IPs and internal hosts) must be blocked
    for ssrf_url in [
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1:8080/admin",
        "https://evil-exfil.example.com/v1.0",
    ]:
        with pytest.raises(ValueError, match="SSRF protection blocked"):
            validate_connector_endpoint(ssrf_url)

    # 4. Entra write scopes must be rejected on read-only inventory connector
    with pytest.raises(ValueError, match="forbids write permission"):
        EntraGraphReadOnlyConnector(granted_scopes=["User.Read.All", "Directory.ReadWrite.All"])

    # 5. Entra nextLink redirect SSRF must be blocked
    with pytest.raises(ValueError, match="SSRF protection blocked"):
        EntraGraphReadOnlyConnector.validate_next_link("https://attacker.controlled.test/v1.0/users?$skiptoken=abc")

    # 6. AWS STS AssumeRole without ExternalId must be rejected
    with pytest.raises(ValueError, match="ExternalId"):
        AwsIamReadOnlyConnector(external_id_present=False)


@pytest.mark.asyncio
async def test_connector_cursor_pagination_and_missing_permission_unknown_semantics():
    conn = SyntheticFixtureConnector(provider="all")
    page1 = await conn.discover(cursor=None, page_size=4)
    assert len(page1.items) == 4
    assert page1.next_cursor == "4"

    page2 = await conn.discover(cursor=page1.next_cursor, page_size=4)
    assert len(page2.items) == 4
    assert page2.items[0].external_id != page1.items[0].external_id

    # Missing scopes must mark completeness < 100%, set MFA to None (UNKNOWN), and never pass posture rules
    degraded_entra = EntraGraphReadOnlyConnector(
        granted_scopes=["User.Read.All"],  # Missing Policy.Read.All and AuditLog.Read.All
        licence_tier="FREE_NO_P1",
    )
    cap = await degraded_entra.health()
    assert "Policy.Read.All" in cap.missing_scopes
    assert "AuditLog.Read.All" in cap.missing_scopes

    discovered = await degraded_entra.discover()
    ents, _ = await degraded_entra.entitlements()
    findings = evaluate_posture_and_conditional_access(
        identities=discovered.items,
        entitlements=ents.items,
        capabilities={"entra": cap},
    )

    ca_findings = [f for f in findings if f.rule_id == "CA-001"]
    mfa_findings = [f for f in findings if f.rule_id == "POS-001"]
    assert len(ca_findings) > 0
    assert all(f.status == "UNKNOWN" for f in ca_findings)
    assert len(mfa_findings) > 0
    assert all(f.status == "UNKNOWN" for f in mfa_findings)


def test_identity_graph_cycle_safety_and_cross_tenant_rejection():
    tenant_id = "tenant-alpha"
    # Build cyclic group membership A -> B -> C -> A plus a privileged hop C -> DomainAdmins
    edges = [
        GraphEdge(
            tenant_id=tenant_id,
            source_node_id="usr:elena",
            source_label="Elena Rostova",
            source_type="user",
            target_node_id="grp:helpdesk-a",
            target_label="Helpdesk Group A",
            target_type="group",
            edge_type="MEMBER_OF",
            provider="ad",
            source_mode="synthetic_fixture",
            is_privileged_path=False,
            evidence_id="ev-101",
            explanation="Elena is a direct member of Helpdesk Group A",
        ),
        GraphEdge(
            tenant_id=tenant_id,
            source_node_id="grp:helpdesk-a",
            source_label="Helpdesk Group A",
            source_type="group",
            target_node_id="grp:nested-b",
            target_label="Nested Group B",
            target_type="group",
            edge_type="NESTED_INTO",
            provider="ad",
            source_mode="synthetic_fixture",
            is_privileged_path=False,
            evidence_id="ev-102",
            explanation="Helpdesk Group A is nested into Nested Group B",
        ),
        # Cyclic back-edge B -> A
        GraphEdge(
            tenant_id=tenant_id,
            source_node_id="grp:nested-b",
            source_label="Nested Group B",
            source_type="group",
            target_node_id="grp:helpdesk-a",
            target_label="Helpdesk Group A",
            target_type="group",
            edge_type="NESTED_INTO",
            provider="ad",
            source_mode="synthetic_fixture",
            is_privileged_path=False,
            evidence_id="ev-103-cycle",
            explanation="Mutual group nesting cycle B -> A",
        ),
        # Privileged escalation edge B -> Backup Operators (Tier0)
        GraphEdge(
            tenant_id=tenant_id,
            source_node_id="grp:nested-b",
            source_label="Nested Group B",
            source_type="group",
            target_node_id="grp:backup-operators",
            target_label="Backup Operators (Tier-0)",
            target_type="ad_group",
            edge_type="NESTED_INTO",
            provider="ad",
            source_mode="synthetic_fixture",
            is_privileged_path=True,
            evidence_id="ev-104-tier0",
            explanation="Nested Group B inherits SeBackupPrivilege via Backup Operators",
        ),
    ]

    engine = IdentityGraphEngine(tenant_id=tenant_id, edges=edges)
    result = engine.find_privilege_paths(start_node_id="usr:elena", max_depth=6)
    assert result["cycles_safely_terminated"] >= 1
    assert len(result["privilege_paths"]) == 1
    path = result["privilege_paths"][0]
    assert path["target_node_id"] == "grp:backup-operators"
    assert path["hop_count"] == 3
    assert all(h["evidence_id"] for h in path["hops"])

    # Cross-tenant edge injection must raise PermissionError
    with pytest.raises(PermissionError, match="Cross-tenant graph edge rejected"):
        IdentityGraphEngine(
            tenant_id=tenant_id,
            edges=[
                *edges,
                GraphEdge(
                    tenant_id="tenant-other",
                    source_node_id="usr:elena",
                    source_label="Elena",
                    source_type="user",
                    target_node_id="grp:other",
                    target_label="Other",
                    target_type="group",
                    edge_type="MEMBER_OF",
                    provider="ad",
                    source_mode="synthetic_fixture",
                    is_privileged_path=True,
                    evidence_id="ev-cross",
                    explanation="Forbidden cross-tenant edge",
                ),
            ],
        )


@pytest.mark.asyncio
async def test_full_posture_rule_coverage_across_ad_entra_aws_ics():
    identities = get_synthetic_identities()
    ents, _ = get_synthetic_entitlements_and_assignments()
    ad_cap = await ActiveDirectoryReadOnlyConnector().health()
    entra_cap = await EntraGraphReadOnlyConnector().health()
    aws_cap = await AwsIamReadOnlyConnector().health()

    findings = evaluate_posture_and_conditional_access(
        identities=identities,
        entitlements=ents,
        capabilities={"ad": ad_cap, "entra": entra_cap, "aws": aws_cap},
    )
    rule_ids = {f.rule_id for f in findings}
    expected_rules = {
        "POS-001",
        "POS-002",
        "POS-003",
        "POS-004",
        "POS-005",
        "POS-006",
        "POS-007",
        "POS-008",
        "CA-001",
        "CA-002",
        "PAM-001",
        "ICS-001",
        "ICS-002",
    }
    assert expected_rules.issubset(rule_ids)
