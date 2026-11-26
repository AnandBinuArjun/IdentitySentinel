"""Milestone 3 verification tests: PAM dual approval & self-approval rejection, expiry idempotency, IGA SoD/JML, Zero Trust."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import pytest

from packages.governance.iga import evaluate_sod_conflicts, simulate_jml_lifecycle_workflow
from packages.governance.pam import (
    TimeBoundAccessGrant,
    process_expired_pam_grants,
    record_pam_approval_decision,
)
from packages.policy import evaluate_zero_trust_access


def test_pam_self_approval_rejected_and_dual_approval_enforced():
    now = datetime(2026, 11, 26, 14, 0, 0, tzinfo=timezone.utc)
    grant = TimeBoundAccessGrant(
        request_id="req-pam-100",
        tenant_id="tenant-alpha",
        requester_id="user-eng-devon",
        target_identity_id="entra-usr-8802-cloudadmin",
        entitlement_id="62e90394-69f5-4237-9190-012177145e10",
        entitlement_name="Global Administrator",
        requested_duration_minutes=60,
        justification="Emergency federation metadata update",
        ticket_ref="INC-2026-4412",
        approvals_required=2,
    )

    # 1. Self-approval MUST be rejected
    with pytest.raises(PermissionError, match="Separation of Duties violation"):
        record_pam_approval_decision(
            grant,
            approver_id="user-eng-devon",
            approver_role="administrator",
            decision="approved",
            comment="Attempting self-approval",
            now=now,
        )

    # 2. First independent approval moves state to 'reviewed' (not yet active)
    record_pam_approval_decision(
        grant,
        approver_id="user-owner-1",
        approver_role="access_owner",
        decision="approved",
        comment="First approval verified ticket INC-2026-4412",
        now=now,
    )
    assert grant.state == "reviewed"
    assert grant.expires_at is None

    # 3. Duplicate approval by the same approver MUST be rejected
    with pytest.raises(ValueError, match="already recorded a decision"):
        record_pam_approval_decision(
            grant,
            approver_id="user-owner-1",
            approver_role="access_owner",
            decision="approved",
            comment="Second click by same approver",
            now=now,
        )

    # 4. Second distinct approver activates the time-limited grant
    record_pam_approval_decision(
        grant,
        approver_id="user-owner-2",
        approver_role="access_owner",
        decision="approved",
        comment="Second independent approval granted",
        now=now,
    )
    assert grant.state == "active"
    assert grant.expires_at == now + timedelta(minutes=60)


def test_pam_expiry_worker_idempotency_and_revocation_failure_alert():
    now = datetime(2026, 11, 26, 14, 0, 0, tzinfo=timezone.utc)
    g1 = TimeBoundAccessGrant(
        request_id="req-exp-1",
        tenant_id="tenant-alpha",
        requester_id="u1",
        target_identity_id="id1",
        entitlement_id="ent1",
        entitlement_name="Domain Admins",
        requested_duration_minutes=30,
        justification="Patching",
        ticket_ref="CHG-101",
        state="active",
        activated_at=now - timedelta(minutes=45),
        expires_at=now - timedelta(minutes=15),
    )
    g2 = TimeBoundAccessGrant(
        request_id="req-exp-fail-2",
        tenant_id="tenant-alpha",
        requester_id="u2",
        target_identity_id="id2",
        entitlement_id="ent2",
        entitlement_name="Backup Operators",
        requested_duration_minutes=30,
        justification="Restore drill",
        ticket_ref="CHG-102",
        state="active",
        activated_at=now - timedelta(minutes=45),
        expires_at=now - timedelta(minutes=10),
    )

    # First run: g1 expires cleanly; g2 simulates a failed revocation and alerts
    res1 = process_expired_pam_grants(
        [g1, g2],
        now=now,
        simulate_revocation_failure_ids={"req-exp-fail-2"},
    )
    assert res1["expired_grant_ids"] == ["req-exp-1"]
    assert g1.state == "expired"
    assert g2.state == "needs_attention"
    assert len(res1["failed_revocations"]) == 1

    # Second run (idempotency check): already expired grant is safely skipped
    res2 = process_expired_pam_grants([g1], now=now + timedelta(minutes=5))
    assert res2["expired_grant_ids"] == []
    assert res2["idempotent_skipped_ids"] == ["req-exp-1"]


def test_iga_sod_detection_and_safe_jml_simulation():
    # Elena holds SG-Finance-AP-Approvers; proposing SG-Finance-Vendor-Creators must trigger SOD-FIN-001
    conflicts = evaluate_sod_conflicts(
        current_entitlements={"SG-Finance-AP-Approvers"},
        proposed_entitlement="SG-Finance-Vendor-Creators",
    )
    assert len(conflicts) == 1
    assert conflicts[0]["rule_id"] == "SOD-FIN-001"

    # Mover simulation into Procurement flags the SoD conflict and does not modify live accounts
    mover_sim = simulate_jml_lifecycle_workflow(
        workflow_type="mover",
        identity_id="S-1-5-21-384920192-1003",
        identity_display="Elena Rostova",
        current_department="Finance",
        new_department="Procurement",
        current_entitlements=["SG-Finance-AP-Approvers"],
    )
    assert mover_sim["simulation_only"] is True
    assert mover_sim["live_account_modified"] is False
    assert len(mover_sim["sod_violations"]) == 1

    # Leaver simulation produces offboarding evidence without altering live accounts
    leaver_sim = simulate_jml_lifecycle_workflow(
        workflow_type="leaver",
        identity_id="S-1-5-21-384920192-1004",
        identity_display="Former Contractor 09",
        current_department="External Vendors",
        new_department=None,
        current_entitlements=["SG-Vendor-VPN"],
    )
    assert leaver_sim["live_account_modified"] is False
    assert any(c["operation"] == "SIMULATE_DISABLE_ACCOUNT" for c in leaver_sim["proposed_changes"])


def test_zero_trust_deny_by_default_and_missing_signals():
    # 1. Missing required signal (`device_compliant` omitted) -> outcome UNKNOWN, access_permitted=False
    res_missing = evaluate_zero_trust_access(
        identity_id="adm.marcus.vance@identitysentinel.test",
        identity_tier="Tier0",
        resource="ldaps://dc01.identitysentinel.test",
        action="directory_admin_bind",
        signals={
            "mfa_verified": True,
            "session_risk_level": "low",
            "network_zone": "paw_management_vlan",
            # device_compliant intentionally missing
        },
    )
    assert res_missing.outcome == "UNKNOWN"
    assert res_missing.access_permitted is False
    assert "device_compliant" in res_missing.missing_signals

    # 2. Tier-0 request with standard MFA (not phishing-resistant) -> DENY
    res_weak_mfa = evaluate_zero_trust_access(
        identity_id="adm.marcus.vance@identitysentinel.test",
        identity_tier="Tier0",
        resource="ldaps://dc01.identitysentinel.test",
        action="directory_admin_bind",
        signals={
            "mfa_verified": True,
            "phishing_resistant_mfa": False,
            "device_compliant": True,
            "session_risk_level": "low",
            "network_zone": "paw_management_vlan",
        },
    )
    assert res_weak_mfa.outcome == "DENY"
    assert res_weak_mfa.access_permitted is False

    # 3. Complete valid Tier-0 PAW + FIDO2 context -> ALLOW
    res_allow = evaluate_zero_trust_access(
        identity_id="adm.marcus.vance@identitysentinel.test",
        identity_tier="Tier0",
        resource="ldaps://dc01.identitysentinel.test",
        action="directory_admin_bind",
        signals={
            "mfa_verified": True,
            "phishing_resistant_mfa": True,
            "device_compliant": True,
            "session_risk_level": "low",
            "network_zone": "paw_management_vlan",
            "auth_protocol": "oidc_fido2",
        },
    )
    assert res_allow.outcome == "ALLOW"
    assert res_allow.access_permitted is True
    assert res_allow.policy_version == "2.1.0"
