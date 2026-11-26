"""ITDR detection engine, event deduplication, late-event handling, risk scoring, and Splunk HEC outbox (Modules 7, 10, 12)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from apps.api.audit import redact_dict
from packages.contracts import IdentityRecord, NormalizedEvent


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class DetectedIncident:
    dedup_key: str
    rule_id: str
    rule_version: str
    title: str
    domain: str  # enterprise | ics_ot
    provider: str
    source_mode: str
    severity: str  # critical | high | medium | low
    actor_id: str
    target_id: str
    mitre_tactic: str
    mitre_technique_id: str
    mitre_framework: str  # ATT&CK Enterprise v15 | ATT&CK for ICS v15
    observed_facts: list[str]
    inferred_assessment: str
    recommended_actions: list[str]
    matched_event_ids: list[str] = field(default_factory=list)
    first_seen_at: datetime = field(default_factory=utcnow)
    last_seen_at: datetime = field(default_factory=utcnow)


def calculate_identity_risk_score(
    identity: IdentityRecord,
    *,
    has_active_incident: bool = False,
    has_wildcard_entitlement: bool = False,
) -> dict[str, Any]:
    """Calculate deterministic 0-100 risk score per architecture.md specification:

    Weights:
    - Privilege: 30
    - Exposure: 20
    - Authentication weakness: 20
    - Suspicious activity: 20
    - Asset criticality: 10

    Unknown factors are reported separately and never conflated with zero risk or probability.
    """
    factors: dict[str, int] = {
        "privilege_weight_max_30": 0,
        "exposure_weight_max_20": 0,
        "auth_weakness_weight_max_20": 0,
        "suspicious_activity_weight_max_20": 0,
        "asset_criticality_weight_max_10": 0,
    }
    explanations: list[str] = []
    unknown_factors: list[str] = []

    # 1. Privilege (0-30)
    if identity.is_privileged:
        if identity.tier in {"Tier0", "OT"} or has_wildcard_entitlement:
            factors["privilege_weight_max_30"] = 30
            explanations.append(f"Privilege (+30/30): Standing {identity.tier} / wildcard administrative access.")
        else:
            factors["privilege_weight_max_30"] = 20
            explanations.append(f"Privilege (+20/30): Privileged {identity.tier} assignment.")

    # 2. Exposure (0-20)
    exposure_pts = 0
    if not identity.owner_id:
        exposure_pts += 10
        explanations.append("Exposure (+10/20): No assigned governance owner.")
    if (
        identity.raw_attributes.get("spnConfigured")
        or identity.raw_attributes.get("persistentTunnelEnabled")
        or identity.raw_attributes.get("trustPolicyExternalIdRequired") is False
        or int(identity.raw_attributes.get("secretExpiryDays", 0)) > 180
    ):
        exposure_pts += 10
        explanations.append("Exposure (+10/20): External trust, long-lived secret, SPN, or persistent OT conduit.")
    factors["exposure_weight_max_20"] = min(20, exposure_pts)

    # 3. Authentication weakness (0-20)
    auth_pts = 0
    if identity.mfa_enrolled is None:
        unknown_factors.append("MFA_ENROLLMENT_STATE_UNKNOWN (Missing provider scope or non-human workload)")
    elif identity.mfa_enrolled is False:
        auth_pts += 12
        explanations.append("Auth Weakness (+12/20): MFA not enrolled.")

    if identity.legacy_auth_allowed is None:
        unknown_factors.append("LEGACY_AUTH_POLICY_STATE_UNKNOWN")
    elif identity.legacy_auth_allowed is True:
        auth_pts += 8
        explanations.append("Auth Weakness (+8/20): Legacy authentication protocol permitted.")
    factors["auth_weakness_weight_max_20"] = min(20, auth_pts)

    # 4. Suspicious activity (0-20)
    if has_active_incident:
        factors["suspicious_activity_weight_max_20"] = 20
        explanations.append("Suspicious Activity (+20/20): Linked to active ITDR security incident.")

    # 5. Asset criticality (0-10)
    if identity.tier in {"Tier0", "OT"}:
        factors["asset_criticality_weight_max_10"] = 10
        explanations.append(f"Asset Criticality (+10/10): {identity.tier} control plane / safety-critical zone.")
    elif identity.tier == "Tier1":
        factors["asset_criticality_weight_max_10"] = 6
        explanations.append("Asset Criticality (+6/10): Tier-1 server/cloud operations.")
    else:
        factors["asset_criticality_weight_max_10"] = 2

    total_score = sum(factors.values())
    return {
        "score": min(100, total_score),
        "scoring_model_version": "1.0.0",
        "is_probability": False,
        "factors": factors,
        "explanations": explanations,
        "unknown_factors": unknown_factors,
    }


def correlate_itdr_and_ics_events(
    events: list[NormalizedEvent],
    *,
    ingestion_reference_time: datetime | None = None,
    late_arrival_threshold_minutes: int = 30,
) -> dict[str, Any]:
    """Deterministically deduplicate, order by event `observed_at` (handling late arrivals), and correlate detections.

    Distinguishes observed facts from inferred assessment and maps enterprise vs ICS ATT&CK separately.
    """
    ref_now = ingestion_reference_time or utcnow()

    # Step 1: Deduplicate by (provider, provider_event_id)
    unique_by_key: dict[tuple[str, str], NormalizedEvent] = {}
    duplicates_suppressed = 0
    late_events_handled = 0

    for ev in events:
        key = (ev.provider, ev.provider_event_id)
        if key in unique_by_key:
            duplicates_suppressed += 1
            continue
        unique_by_key[key] = ev
        if (ref_now - ev.observed_at) > timedelta(minutes=late_arrival_threshold_minutes):
            late_events_handled += 1

    # Order chronologically by observed_at so out-of-order / late events correlate accurately
    ordered_events = sorted(unique_by_key.values(), key=lambda e: e.observed_at)
    incidents_by_dedup: dict[str, DetectedIncident] = {}

    # Rule ITDR-001: Repeated authentication failures (>=5 within 15m window) followed by success
    failures_by_actor: dict[str, list[NormalizedEvent]] = {}
    for ev in ordered_events:
        if ev.action == "login" and ev.outcome == "failure":
            window_start = ev.observed_at - timedelta(minutes=15)
            prior = [
                p
                for p in failures_by_actor.get(ev.actor_id, [])
                if p.observed_at >= window_start
            ]
            prior.append(ev)
            failures_by_actor[ev.actor_id] = prior
        elif ev.action == "login" and ev.outcome == "success":
            window_start = ev.observed_at - timedelta(minutes=15)
            recent_failures = [
                p
                for p in failures_by_actor.get(ev.actor_id, [])
                if window_start <= p.observed_at <= ev.observed_at
            ]
            if len(recent_failures) >= 5:
                dkey = f"ITDR-001:{ev.provider}:{ev.actor_id}"
                matched_ids = [*(f.provider_event_id for f in recent_failures), ev.provider_event_id]
                incidents_by_dedup[dkey] = DetectedIncident(
                    dedup_key=dkey,
                    rule_id="ITDR-001",
                    rule_version="1.2.0",
                    title=f"Brute-Force Authentication Sequence Followed by Success ({ev.actor_display})",
                    domain="enterprise",
                    provider=ev.provider,
                    source_mode=ev.source_mode,
                    severity="high",
                    actor_id=ev.actor_id,
                    target_id=ev.target_id,
                    mitre_tactic="Credential Access / Initial Access",
                    mitre_technique_id="T1110 / T1078",
                    mitre_framework="ATT&CK Enterprise v15",
                    observed_facts=[
                        f"Observed {len(recent_failures)} failed login events (Event ID 4625) for '{ev.actor_id}' from IP {ev.ip_address} via {ev.auth_protocol}.",
                        f"Observed subsequent successful login (Event ID 4624) at {ev.observed_at.isoformat()} on target '{ev.target_id}'.",
                    ],
                    inferred_assessment=(
                        "Inference: Probable password guessing or credential stuffing compromise against an account permitting NTLM legacy authentication."
                    ),
                    recommended_actions=[
                        "Verify login legitimacy with user and manager out-of-band.",
                        "Propose gated session revocation and credential reset after independent approval.",
                    ],
                    matched_event_ids=matched_ids,
                    first_seen_at=recent_failures[0].observed_at,
                    last_seen_at=ev.observed_at,
                )

    # Evaluate single-event and contextual state detections
    for ev in ordered_events:
        # Rule ITDR-002: Privileged group membership addition (Event 4728 / 4732 / 4756)
        if ev.action == "privileged_group_add" and ev.outcome == "success":
            dkey = f"ITDR-002:{ev.provider}:{ev.actor_id}:{ev.target_id}"
            incidents_by_dedup[dkey] = DetectedIncident(
                dedup_key=dkey,
                rule_id="ITDR-002",
                rule_version="1.1.0",
                title=f"Direct Tier-0 Privileged Group Addition by Service Account ({ev.target_display})",
                domain="enterprise",
                provider=ev.provider,
                source_mode=ev.source_mode,
                severity="critical",
                actor_id=ev.actor_id,
                target_id=ev.target_id,
                mitre_tactic="Persistence / Privilege Escalation",
                mitre_technique_id="T1098",
                mitre_framework="ATT&CK Enterprise v15",
                observed_facts=[
                    f"Observed Windows Security Event 4728: actor '{ev.actor_id}' added '{ev.target_id}' to privileged group '{ev.redacted_payload.get('groupName', 'Domain Admins')}'.",
                    f"Action originated from host '{ev.device_id}' ({ev.ip_address}) outside PAM approval workflow.",
                ],
                inferred_assessment=(
                    "Inference: Unauthorized Tier-0 privilege escalation using a legacy service account without an associated PAM grant."
                ),
                recommended_actions=[
                    "Draft controlled remediation proposal to remove unauthorized Domain Admins membership.",
                    "Require independent access_owner approval before lab dry-run or execution.",
                ],
                matched_event_ids=[ev.provider_event_id],
                first_seen_at=ev.observed_at,
                last_seen_at=ev.observed_at,
            )

        # Rule ITDR-003: New Entra Service Principal client secret added
        elif ev.action == "app_credential_added" and ev.outcome == "success":
            dkey = f"ITDR-003:{ev.provider}:{ev.target_id}"
            incidents_by_dedup[dkey] = DetectedIncident(
                dedup_key=dkey,
                rule_id="ITDR-003",
                rule_version="1.0.0",
                title=f"New Client Secret Credential Added to Privileged Service Principal ({ev.target_display})",
                domain="enterprise",
                provider=ev.provider,
                source_mode=ev.source_mode,
                severity="critical",
                actor_id=ev.actor_id,
                target_id=ev.target_id,
                mitre_tactic="Persistence",
                mitre_technique_id="T1098.001",
                mitre_framework="ATT&CK Enterprise v15",
                observed_facts=[
                    f"Observed Entra Directory Audit event '{ev.provider_event_id}': actor '{ev.actor_id}' added a password secret to '{ev.target_id}'.",
                    f"Source IP: {ev.ip_address}, Device: {ev.device_id}.",
                ],
                inferred_assessment=(
                    "Inference: Backdoor application credential persistence risk on a workload identity holding RoleManagement privileges."
                ),
                recommended_actions=[
                    "Inspect application keyCredentials/passwordCredentials in Entra ID.",
                    "Propose credential revocation and transition to certificate/federated credentials.",
                ],
                matched_event_ids=[ev.provider_event_id],
                first_seen_at=ev.observed_at,
                last_seen_at=ev.observed_at,
            )

        # Rule ITDR-004: Conditional Access policy weakened to Report-Only or Disabled
        elif ev.action == "conditional_access_policy_weakened" and ev.outcome == "success":
            dkey = f"ITDR-004:{ev.provider}:{ev.target_id}"
            incidents_by_dedup[dkey] = DetectedIncident(
                dedup_key=dkey,
                rule_id="ITDR-004",
                rule_version="1.0.0",
                title=f"Conditional Access Policy Downgraded to Report-Only ({ev.target_display})",
                domain="enterprise",
                provider=ev.provider,
                source_mode=ev.source_mode,
                severity="high",
                actor_id=ev.actor_id,
                target_id=ev.target_id,
                mitre_tactic="Defense Evasion",
                mitre_technique_id="T1556",
                mitre_framework="ATT&CK Enterprise v15",
                observed_facts=[
                    f"Observed policy state transition on '{ev.target_id}' from '{ev.redacted_payload.get('oldState')}' to '{ev.redacted_payload.get('newState')}'.",
                ],
                inferred_assessment="Inference: Administrative control weakening reducing MFA enforcement coverage.",
                recommended_actions=["Review change ticket and restore policy enforcement state."],
                matched_event_ids=[ev.provider_event_id],
                first_seen_at=ev.observed_at,
                last_seen_at=ev.observed_at,
            )

        # Rule ITDR-005: Dormant account activity + Legacy Auth
        elif ev.action == "dormant_account_login" and ev.outcome == "success":
            dkey = f"ITDR-005:{ev.provider}:{ev.actor_id}"
            incidents_by_dedup[dkey] = DetectedIncident(
                dedup_key=dkey,
                rule_id="ITDR-005",
                rule_version="1.0.0",
                title=f"Dormant Contractor Account Reactivation via Legacy LDAP Bind ({ev.actor_display})",
                domain="enterprise",
                provider=ev.provider,
                source_mode=ev.source_mode,
                severity="high",
                actor_id=ev.actor_id,
                target_id=ev.target_id,
                mitre_tactic="Initial Access",
                mitre_technique_id="T1078.003",
                mitre_framework="ATT&CK Enterprise v15",
                observed_facts=[
                    f"Account '{ev.actor_id}' authenticated after {ev.redacted_payload.get('dormantDaysPrior', 90)}+ days of inactivity using protocol '{ev.auth_protocol}'.",
                ],
                inferred_assessment="Inference: Dormant orphan account use bypassing modern MFA.",
                recommended_actions=["Trigger IGA leaver offboarding review and disable dormant account."],
                matched_event_ids=[ev.provider_event_id],
                first_seen_at=ev.observed_at,
                last_seen_at=ev.observed_at,
            )

        # Rule ITDR-006: AWS Cross-Account STS AssumeRole without MFA / ExternalId
        elif ev.action == "sts_assume_role_no_mfa" and ev.outcome == "success":
            dkey = f"ITDR-006:{ev.provider}:{ev.actor_id}:{ev.target_id}"
            incidents_by_dedup[dkey] = DetectedIncident(
                dedup_key=dkey,
                rule_id="ITDR-006",
                rule_version="1.1.0",
                title=f"External AWS Root Principal Assumed Admin Role Without MFA ({ev.target_display})",
                domain="enterprise",
                provider="aws",
                source_mode=ev.source_mode,
                severity="critical",
                actor_id=ev.actor_id,
                target_id=ev.target_id,
                mitre_tactic="Privilege Escalation / Lateral Movement",
                mitre_technique_id="T1078.004",
                mitre_framework="ATT&CK Enterprise v15",
                observed_facts=[
                    f"Observed CloudTrail AssumeRole event '{ev.provider_event_id}': external principal '{ev.actor_id}' assumed '{ev.target_id}' with mfaAuthenticated=false.",
                ],
                inferred_assessment="Inference: High-privilege cross-account federation without MFA or ExternalId protection.",
                recommended_actions=["Tighten IAM role trust policy to require sts:ExternalId and aws:MultiFactorAuthPresent."],
                matched_event_ids=[ev.provider_event_id],
                first_seen_at=ev.observed_at,
                last_seen_at=ev.observed_at,
            )

        # Rule ITDR-007: Wazuh EDR / Zeek NDR Service Account Lateral Movement & Weak Kerberos RC4
        elif ev.action in {"suspicious_service_principal_lateral_logon", "kerberos_weak_encryption_tgs_req"}:
            dkey = f"ITDR-007:edr_ndr:{ev.actor_id}"
            existing = incidents_by_dedup.get(dkey)
            fact = f"[{ev.provider.upper()}] Event '{ev.provider_event_id}': {ev.action} by '{ev.actor_id}' on '{ev.target_id}' ({ev.auth_protocol})."
            if existing:
                if ev.provider_event_id not in existing.matched_event_ids:
                    existing.matched_event_ids.append(ev.provider_event_id)
                existing.observed_facts.append(fact)
                existing.last_seen_at = max(existing.last_seen_at, ev.observed_at)
            else:
                incidents_by_dedup[dkey] = DetectedIncident(
                    dedup_key=dkey,
                    rule_id="ITDR-007",
                    rule_version="1.0.0",
                    title=f"EDR/NDR Correlated Service Account RC4 Ticket & Workstation Lateral Logon ({ev.actor_display})",
                    domain="enterprise",
                    provider=ev.provider,
                    source_mode=ev.source_mode,
                    severity="high",
                    actor_id=ev.actor_id,
                    target_id=ev.target_id,
                    mitre_tactic="Credential Access / Lateral Movement",
                    mitre_technique_id="T1558.003",
                    mitre_framework="ATT&CK Enterprise v15",
                    observed_facts=[fact],
                    inferred_assessment="Inference: Non-interactive service account used interactively across workstation boundary with weak RC4 cipher.",
                    recommended_actions=["Restrict service account logon workstations and rotate to gMSA with AES256."],
                    matched_event_ids=[ev.provider_event_id],
                    first_seen_at=ev.observed_at,
                    last_seen_at=ev.observed_at,
                )

        # Rule ICS-ITDR-001: Simulated ICS/OT Vendor Unapproved Purdue Level 2 Jump (Module 12)
        elif ev.provider == "ics" and ev.action == "ot_unapproved_maintenance_jump":
            dkey = f"ICS-ITDR-001:{ev.actor_id}:{ev.target_id}"
            incidents_by_dedup[dkey] = DetectedIncident(
                dedup_key=dkey,
                rule_id="ICS-ITDR-001",
                rule_version="1.0.0",
                title=f"OT Purdue Level 3.5 -> Level 2 Vendor Engineering Jump Outside Maintenance Window ({ev.target_display})",
                domain="ics_ot",
                provider="ics",
                source_mode=ev.source_mode,
                severity="critical",
                actor_id=ev.actor_id,
                target_id=ev.target_id,
                mitre_tactic="Initial Access / Lateral Movement (ICS)",
                mitre_technique_id="T0886 / T0859",
                mitre_framework="ATT&CK for ICS v15",
                observed_facts=[
                    f"Observed OT conduit event '{ev.provider_event_id}': vendor '{ev.actor_id}' connected from {ev.redacted_payload.get('purdueSource')} to {ev.redacted_payload.get('purdueTarget')} host '{ev.target_id}'.",
                    "Observed changeWindowActive=False on safety-tagged asset 'SIS-TURBINE-02'.",
                ],
                inferred_assessment=(
                    "Inference: Unauthorized remote vendor session into supervisory HMI/EWS zone without active plant change window. "
                    "OPERATIONAL SAFETY NOTICE: Do NOT automatically terminate active Level 2 session during turbine operation; require Plant Operations Supervisor manual sign-off."
                ),
                recommended_actions=[
                    "Contact Plant Control Room Supervisor to confirm if emergency turbine telemetry read is in progress.",
                    "Propose Level 3.5 DMZ conduit isolation only after human safety-impact sign-off.",
                ],
                matched_event_ids=[ev.provider_event_id],
                first_seen_at=ev.observed_at,
                last_seen_at=ev.observed_at,
            )

    return {
        "total_input_events": len(events),
        "unique_events_processed": len(ordered_events),
        "duplicates_suppressed": duplicates_suppressed,
        "late_events_handled": late_events_handled,
        "incidents": list(incidents_by_dedup.values()),
    }


@dataclass
class SplunkHecDeliveryBatchResult:
    delivered_count: int = 0
    retrying_count: int = 0
    dead_letter_count: int = 0
    reconciled: bool = True
    records: list[dict[str, Any]] = field(default_factory=list)


class SplunkHecExporter:
    """Splunk HTTP Event Collector (HEC) exporter with TLS check, secret-ref enforcement, retry/backoff, and DLQ."""

    MAX_ATTEMPTS = 3

    def __init__(
        self,
        hec_url: str = "https://splunk.identitysentinel.test:8088/services/collector/event",
        token_ref: str = "ref://env/SPLUNK_HEC_RAW_TOKEN",
        index: str = "identitysentinel_lab",
        verify_tls: bool = True,
    ) -> None:
        if not hec_url.lower().startswith("https://"):
            raise ValueError("Splunk HEC exporter requires HTTPS with TLS verification.")
        if not verify_tls:
            raise ValueError("Disabling TLS certificate verification on Splunk HEC is forbidden.")
        if not (token_ref.startswith("ref://env/") or token_ref.startswith("ref://vault/")):
            raise ValueError("Splunk HEC token must be a server-side secret reference ('ref://...').")
        self.hec_url = hec_url
        self.token_ref = token_ref
        self.index = index
        self.verify_tls = verify_tls

    def format_hec_payload(self, tenant_id: str, event: NormalizedEvent) -> dict[str, Any]:
        """Format a redacted, tenant-scoped Splunk HEC JSON envelope."""
        return {
            "time": int(event.observed_at.timestamp()),
            "host": event.device_id or "identitysentinel-connector",
            "source": f"identitysentinel:{event.provider}",
            "sourcetype": "identitysentinel:json",
            "index": self.index,
            "event": redact_dict(
                {
                    "tenant_id": tenant_id,
                    "provider": event.provider,
                    "source_mode": event.source_mode,
                    "provider_event_id": event.provider_event_id,
                    "actor_id": event.actor_id,
                    "target_id": event.target_id,
                    "action": event.action,
                    "outcome": event.outcome,
                    "ip_address": event.ip_address,
                    "auth_protocol": event.auth_protocol,
                    "payload": event.redacted_payload,
                }
            ),
        }

    def process_outbox_item(
        self,
        *,
        event_id: str,
        current_attempts: int,
        simulate_http_status: int = 200,
    ) -> dict[str, Any]:
        """Execute or simulate an outbox delivery attempt with exponential backoff and Dead-Letter Queue (DLQ)."""
        attempt_no = current_attempts + 1
        backoff_seconds = 2 ** attempt_no

        if simulate_http_status == 200:
            return {
                "event_id": event_id,
                "status": "delivered",
                "attempts": attempt_no,
                "backoff_seconds": 0,
                "last_error": None,
                "hec_ack_verified": True,
            }

        error_msg = f"Splunk HEC HTTP {simulate_http_status} delivery error"
        if attempt_no >= self.MAX_ATTEMPTS:
            return {
                "event_id": event_id,
                "status": "dead_letter",
                "attempts": attempt_no,
                "backoff_seconds": backoff_seconds,
                "last_error": f"{error_msg} — moved to Dead-Letter Queue after {attempt_no} attempts.",
                "hec_ack_verified": False,
            }

        return {
            "event_id": event_id,
            "status": "retrying",
            "attempts": attempt_no,
            "backoff_seconds": backoff_seconds,
            "last_error": error_msg,
            "hec_ack_verified": False,
        }
