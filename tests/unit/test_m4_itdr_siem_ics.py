"""Milestone 4 verification tests: ITDR event replay, deduplication, late arrivals, risk scoring, Splunk HEC DLQ, ICS."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import pytest

from packages.connectors.fixtures import get_synthetic_events, get_synthetic_identities
from packages. connectors.wazuh import WazuhEdrReadOnlyConnector
from packages.connectors.zeek import ZeekNdrReadOnlyConnector
from packages.detection import (
    SplunkHecExporter,
    calculate_identity_risk_score,
    correlate_itdr_and_ics_events,
)


@pytest.mark.asyncio
async def test_itdr_event_replay_deduplication_late_events_and_ics_mapping():
    synthetic_events = get_synthetic_events()
    wazuh_page = await WazuhEdrReadOnlyConnector().events()
    zeek_page = await ZeekNdrReadOnlyConnector().events()

    all_events = [*synthetic_events, *wazuh_page.items, *zeek_page.items]
    # Add 2 intentional duplicate events and reverse order to test out-of-order / late event handling
    duplicated_stream = list(reversed([*all_events, synthetic_events[0], synthetic_events[6]]))

    ref_time = datetime(2026, 11, 26, 13, 0, 0, tzinfo=timezone.utc)
    result = correlate_itdr_and_ics_events(
        duplicated_stream,
        ingestion_reference_time=ref_time,
        late_arrival_threshold_minutes=30,
    )

    assert result["duplicates_suppressed"] == 2
    assert result["late_events_handled"] > 0

    incidents = result["incidents"]
    rule_ids = {inc.rule_id for inc in incidents}
    assert {
        "ITDR-001",
        "ITDR-002",
        "ITDR-003",
        "ITDR-004",
        "ITDR-005",
        "ITDR-006",
        "ITDR-007",
        "ICS-ITDR-001",
    }.issubset(rule_ids)

    # Verify ICS incident uses separate ATT&CK for ICS framework and documents availability impact
    ics_inc = next(inc for inc in incidents if inc.rule_id == "ICS-ITDR-001")
    assert ics_inc.domain == "ics_ot"
    assert ics_inc.mitre_framework == "ATT&CK for ICS v15"
    assert "T0886" in ics_inc.mitre_technique_id
    assert "OPERATIONAL SAFETY NOTICE" in ics_inc.inferred_assessment


def test_risk_score_calculation_and_explicit_unknown_factors():
    identities = get_synthetic_identities()
    # svc.backup.exec has Tier0 privilege (30), unowned + SPN exposure (20), no MFA + legacy auth (20), asset Tier0 (10)
    svc_backup = next(i for i in identities if "svc.backup.exec" in i.principal_name)
    score_active = calculate_identity_risk_score(
        svc_backup,
        has_active_incident=True,
        has_wildcard_entitlement=True,
    )
    assert score_active["score"] == 100
    assert score_active["is_probability"] is False
    assert score_active["factors"]["privilege_weight_max_30"] == 30
    assert score_active["factors"]["suspicious_activity_weight_max_20"] == 20

    # Service principal with mfa_enrolled=None must report unknown factor explicitly
    sp_identity = next(i for i in identities if i.identity_type == "service_principal")
    score_sp = calculate_identity_risk_score(sp_identity, has_active_incident=False)
    assert len(score_sp["unknown_factors"]) >= 1
    assert any("UNKNOWN" in u for u in score_sp["unknown_factors"])


def test_splunk_hec_tls_redaction_retry_and_dead_letter_queue():
    # 1. Non-HTTPS or disabled TLS must be rejected
    with pytest.raises(ValueError, match="requires HTTPS"):
        SplunkHecExporter(hec_url="http://splunk.identitysentinel.test:8088/services/collector")

    with pytest.raises(ValueError, match="Disabling TLS"):
        SplunkHecExporter(verify_tls=False)

    with pytest.raises(ValueError, match="server-side secret reference"):
        SplunkHecExporter(token_ref="PlaintextTokenValue")

    exporter = SplunkHecExporter()
    ev = get_synthetic_events()[0]
    ev.redacted_payload["raw_secret_token"] = "MustNotLeakToSiem"
    payload = exporter.format_hec_payload("tenant-alpha", ev)
    assert payload["index"] == "identitysentinel_lab"
    assert payload["sourcetype"] == "identitysentinel:json"
    assert payload["event"]["payload"]["raw_secret_token"] == "[REDACTED]"

    # 2. Retry backoff and transition to dead_letter after MAX_ATTEMPTS (3)
    attempt1 = exporter.process_outbox_item(event_id="ev-1", current_attempts=0, simulate_http_status=503)
    assert attempt1["status"] == "retrying"
    assert attempt1["attempts"] == 1
    assert attempt1["backoff_seconds"] == 2

    attempt2 = exporter.process_outbox_item(event_id="ev-1", current_attempts=1, simulate_http_status=429)
    assert attempt2["status"] == "retrying"
    assert attempt2["attempts"] == 2
    assert attempt2["backoff_seconds"] == 4

    attempt3 = exporter.process_outbox_item(event_id="ev-1", current_attempts=2, simulate_http_status=503)
    assert attempt3["status"] == "dead_letter"
    assert attempt3["attempts"] == 3

    # Successful delivery
    ok = exporter.process_outbox_item(event_id="ev-2", current_attempts=0, simulate_http_status=200)
    assert ok["status"] == "delivered"
    assert ok["hec_ack_verified"] is True
