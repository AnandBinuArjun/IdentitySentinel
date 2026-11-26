"""Milestone 5 verification tests: Controlled remediation dry-run, SoD approval, expiry/freshness/allowlist gates, and redacted reports."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import pytest

from packages.remediation import (
    RemediationProposal,
    approve_remediation_proposal,
    execute_remediation_proposal,
    generate_remediation_dry_run_preview,
    rollback_remediation_proposal,
)
from packages.reporting import export_records_redacted, generate_executive_and_posture_report


def test_remediation_disabled_by_default_sod_and_gate_rechecks():
    now = datetime(2026, 11, 26, 15, 0, 0, tzinfo=timezone.utc)
    proposal = RemediationProposal(
        remediation_id="rem-001",
        tenant_id="tenant-alpha",
        requester_id="analyst-1",
        title="Remove unauthorized Domain Admins membership for elena.rostova",
        provider="ad",
        target_host="dc01.identitysentinel.test",
        target_identity_id="elena.rostova@identitysentinel.test",
        action_type="remove_group_member",
        evidence_id="ev-4728-01",
        evidence_observed_at=now - timedelta(minutes=10),
    )

    # 1. Dry-run preview transitions draft -> previewed
    generate_remediation_dry_run_preview(proposal)
    assert proposal.state == "previewed"
    assert proposal.dry_run_preview["dry_run_only"] is True
    assert "sentinel-rollback" in proposal.dry_run_preview["rollback_command_template"]

    # 2. Self-approval by requester MUST be rejected
    with pytest.raises(PermissionError, match="Separation of Duties violation"):
        approve_remediation_proposal(
            proposal,
            approver_id="analyst-1",
            now=now,
        )

    # 3. Independent approver transitions previewed -> approved
    approve_remediation_proposal(
        proposal,
        approver_id="owner-2",
        approval_expiry_minutes=60,
        now=now,
    )
    assert proposal.state == "approved"

    # 4. Live execution (`dry_run=False`) MUST fail when `lab_execution_enabled=False` (default)
    with pytest.raises(PermissionError, match="LAB_EXECUTION_ENABLED is false"):
        execute_remediation_proposal(
            proposal,
            executor_id="admin-1",
            dry_run=False,
            lab_execution_enabled=False,
            allowlisted_targets=["dc01.identitysentinel.test"],
            now=now + timedelta(minutes=5),
        )

    # 5. Execution against non-allowlisted target host MUST be rejected
    with pytest.raises(PermissionError, match="not in LAB_TARGET_ALLOWLIST"):
        execute_remediation_proposal(
            proposal,
            executor_id="admin-1",
            dry_run=True,
            lab_execution_enabled=False,
            allowlisted_targets=["other-host.test"],
            now=now + timedelta(minutes=5),
        )

    # 6. Execution after approval expiry MUST be rejected
    with pytest.raises(PermissionError, match="approval has expired"):
        execute_remediation_proposal(
            proposal,
            executor_id="admin-1",
            dry_run=True,
            lab_execution_enabled=False,
            allowlisted_targets=["dc01.identitysentinel.test"],
            now=now + timedelta(minutes=120),
        )

    # 7. Execution when supporting evidence is stale (>30m old) MUST be rejected
    stale_proposal = RemediationProposal(
        remediation_id="rem-stale",
        tenant_id="tenant-alpha",
        requester_id="analyst-1",
        title="Stale evidence test",
        provider="ad",
        target_host="dc01.identitysentinel.test",
        target_identity_id="elena.rostova@identitysentinel.test",
        action_type="remove_group_member",
        evidence_id="ev-old",
        evidence_observed_at=now - timedelta(minutes=90),
    )
    approve_remediation_proposal(stale_proposal, approver_id="owner-2", now=now)
    with pytest.raises(PermissionError, match="exceeds max freshness window"):
        execute_remediation_proposal(
            stale_proposal,
            executor_id="admin-1",
            dry_run=True,
            allowlisted_targets=["dc01.identitysentinel.test"],
            max_evidence_age_minutes=30,
            now=now,
        )

    # 8. Valid dry-run execution succeeds and records verification report + rollback
    report = execute_remediation_proposal(
        proposal,
        executor_id="admin-1",
        dry_run=True,
        lab_execution_enabled=False,
        allowlisted_targets=["dc01.identitysentinel.test"],
        now=now + timedelta(minutes=5),
    )
    assert report["outcome"] == "verified"
    assert report["live_system_modified"] is False
    assert proposal.state == "verified"

    rb = rollback_remediation_proposal(proposal, operator_id="admin-1", now=now + timedelta(minutes=10))
    assert rb["state"] == "rolled_back"


def test_ics_ot_remediation_requires_plant_supervisor_signoff():
    now = datetime(2026, 11, 26, 15, 0, 0, tzinfo=timezone.utc)
    ot_proposal = RemediationProposal(
        remediation_id="rem-ot-01",
        tenant_id="tenant-alpha",
        requester_id="analyst-1",
        title="Isolate Level 3.5 vendor conduit after out-of-window jump",
        provider="ics",
        domain="ics_ot",
        target_host="dmz-conduit.identitysentinel.test",
        target_identity_id="vendor.siemens.sim@dmz-jump.identitysentinel.test",
        action_type="isolate_ot_vendor_conduit",
        evidence_id="ics-ev-501",
        evidence_observed_at=now,
    )
    generate_remediation_dry_run_preview(ot_proposal)
    assert ot_proposal.availability_impact == "HIGH_SAFETY_CRITICAL"

    with pytest.raises(PermissionError, match="plant_supervisor_signoff"):
        approve_remediation_proposal(
            ot_proposal,
            approver_id="owner-2",
            plant_supervisor_signoff=False,
            now=now,
        )

    approve_remediation_proposal(
        ot_proposal,
        approver_id="owner-2",
        plant_supervisor_signoff=True,
        now=now,
    )
    assert ot_proposal.state == "approved"


def test_reporting_provenance_and_redacted_exports():
    summary = generate_executive_and_posture_report(
        tenant_id="tenant-alpha",
        tenant_name="Alpha Lab",
        environment_mode="synthetic_fixture",
        identities=[{"id": "1", "is_privileged": True, "tier": "Tier0", "source_mode": "synthetic_fixture"}],
        findings=[{"status": "PASS"}, {"status": "FAIL"}, {"status": "UNKNOWN"}],
        incidents=[{"status": "open", "domain": "ics_ot"}],
        reviews=[{"id": "rev-1"}],
    )
    assert summary["data_provenance"]["contains_synthetic_fixtures"] is True
    assert summary["metrics"]["posture_counts"]["UNKNOWN"] == 1

    # Redacted export test + cross-tenant block
    exported = export_records_redacted(
        tenant_id="tenant-alpha",
        export_format="json",
        dataset_name="connectors",
        records=[
            {
                "tenant_id": "tenant-alpha",
                "name": "AD Connector",
                "secret_ref": "ref://env/AD_PW",
                "client_secret": "RawSecretValueShouldBeRedacted",
            }
        ],
    )
    assert "[REDACTED]" in exported["content"]
    assert "RawSecretValueShouldBeRedacted" not in exported["content"]

    with pytest.raises(PermissionError, match="Cross-tenant record blocked"):
        export_records_redacted(
            tenant_id="tenant-alpha",
            export_format="csv",
            dataset_name="identities",
            records=[{"tenant_id": "tenant-bravo", "name": "Other Tenant Row"}],
        )
