"""Live-Lab Verification Gate Tests (`tests/integration/test_m8_live_lab_harness.py`).

Executes the local authorised lab protocol harness across AD DS (LDAPS/WEF), Microsoft Entra ID (Graph v1.0),
AWS IAM/CloudTrail (STS AssumeRole with ExternalId), Wazuh EDR, Zeek NDR, and Splunk HEC (`identitysentinel_lab`),
verifying 100% source count and SIEM index delivery reconciliation.
"""

from __future__ import annotations

import uuid
import pytest

from infrastructure.lab.local_lab_harness import LocalAuthorisedLabHarness


@pytest.mark.asyncio
async def test_authorised_lab_harness_end_to_end_reconciliation():
    harness = LocalAuthorisedLabHarness()
    tenant_id = str(uuid.uuid4())

    report = await harness.execute_full_lab_verification_exercises(tenant_id=tenant_id)

    assert report["source_mode"] == "authorised_lab"
    assert report["ad_ldaps_verified"] is True
    assert report["entra_graph_nextlink_verified"] is True
    assert report["aws_sts_external_id_verified"] is True

    # Source count reconciliation
    counts = report["source_counts"]
    assert counts["ad_identities"] == 5
    assert counts["entra_identities"] == 3
    assert counts["aws_identities"] == 2
    assert counts["total_identities_reconciled"] == 10
    assert counts["total_entitlements_reconciled"] >= 8

    # Posture and ITDR detections verified in authorised_lab mode
    assert report["posture_findings_verified"] >= 15
    assert report["itdr_incidents_correlated"] >= 6

    # Splunk HEC delivery and index count 100% reconciliation
    splunk_rec = report["splunk_hec_reconciliation"]
    assert splunk_rec["events_sent"] == 13
    assert splunk_rec["events_indexed_in_identitysentinel_lab"] == 13
    assert splunk_rec["reconciled_100_pct"] is True
