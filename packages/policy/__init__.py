"""Deny-by-default Zero Trust policy evaluation engine (Module 9 / M07).

Evaluates identity, resource, device, and session signals against versioned policies.
Crucial contract (PRD M07 / ADR 0004):
- Missing required signal NEVER defaults to allow; returns explicit `UNKNOWN` (with access denied) or `DENY`.
- Policy version and evaluation rationale are recorded for every preview and decision.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class ZeroTrustPolicy:
    policy_id: str
    name: str
    version: str
    required_signals: list[str] = field(
        default_factory=lambda: [
            "mfa_verified",
            "device_compliant",
            "session_risk_level",
            "network_zone",
        ]
    )
    require_phishing_resistant_for_tier0: bool = True
    allowed_session_risk_levels: set[str] = field(default_factory=lambda: {"low"})
    blocked_auth_protocols: set[str] = field(
        default_factory=lambda: {"ntlm", "ntlm_v2", "basic", "ldap_simple_bind_legacy", "rc4_hmac"}
    )


DEFAULT_ZERO_TRUST_POLICY = ZeroTrustPolicy(
    policy_id="zt-pol-core-001",
    name="Enterprise & Hybrid Tier-0 Zero Trust Access Policy",
    version="2.1.0",
)


@dataclass
class ZeroTrustEvaluationResult:
    policy_id: str
    policy_version: str
    outcome: str  # ALLOW | DENY | UNKNOWN
    access_permitted: bool
    missing_signals: list[str]
    rationale: list[str]
    evaluated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "outcome": self.outcome,
            "access_permitted": self.access_permitted,
            "missing_signals": self.missing_signals,
            "rationale": self.rationale,
            "evaluated_at": self.evaluated_at,
        }


def evaluate_zero_trust_access(
    *,
    identity_id: str,
    identity_tier: str,
    resource: str,
    action: str,
    signals: dict[str, Any],
    policy: ZeroTrustPolicy | None = None,
) -> ZeroTrustEvaluationResult:
    """Evaluate access request context with strict deny-by-default semantics."""
    active_policy = policy or DEFAULT_ZERO_TRUST_POLICY
    rationale: list[str] = []
    missing_signals: list[str] = []

    for req_sig in active_policy.required_signals:
        if req_sig not in signals or signals[req_sig] is None:
            missing_signals.append(req_sig)

    if missing_signals:
        rationale.append(
            f"Deny-by-default triggered: required telemetry signals {missing_signals} are missing or unverified."
        )
        return ZeroTrustEvaluationResult(
            policy_id=active_policy.policy_id,
            policy_version=active_policy.version,
            outcome="UNKNOWN",
            access_permitted=False,
            missing_signals=missing_signals,
            rationale=rationale,
            evaluated_at=utcnow().isoformat(),
        )

    # Check 1: Legacy / weak authentication protocol
    protocol = str(signals.get("auth_protocol", "oidc_fido2")).lower().strip()
    if protocol in active_policy.blocked_auth_protocols:
        rationale.append(f"Denied: legacy/weak authentication protocol '{protocol}' is forbidden.")

    # Check 2: MFA verification
    if signals.get("mfa_verified") is not True:
        rationale.append("Denied: multi-factor authentication was not verified for this session.")

    # Check 3: Tier-0 / OT phishing-resistant MFA requirement
    if (
        active_policy.require_phishing_resistant_for_tier0
        and identity_tier in {"Tier0", "OT"}
        and signals.get("phishing_resistant_mfa") is not True
    ):
        rationale.append(
            f"Denied: {identity_tier} access to '{resource}' requires phishing-resistant MFA (FIDO2 / PKI)."
        )

    # Check 4: Device compliance posture
    if signals.get("device_compliant") is not True:
        rationale.append("Denied: endpoint device compliance check failed or device is unmanaged.")

    # Check 5: Session risk level
    risk_level = str(signals.get("session_risk_level", "high")).lower().strip()
    if risk_level not in active_policy.allowed_session_risk_levels:
        rationale.append(
            f"Denied: real-time session risk level '{risk_level}' exceeds allowed threshold {sorted(active_policy.allowed_session_risk_levels)}."
        )

    # Check 6: ICS/OT zone maintenance window enforcement
    if identity_tier == "OT" or "ot-zone" in resource.lower():
        if signals.get("approved_maintenance_window") is not True:
            rationale.append(
                "Denied: OT Purdue Level 2/3.5 access requires an active, operator-approved maintenance window."
            )

    if rationale:
        return ZeroTrustEvaluationResult(
            policy_id=active_policy.policy_id,
            policy_version=active_policy.version,
            outcome="DENY",
            access_permitted=False,
            missing_signals=[],
            rationale=rationale,
            evaluated_at=utcnow().isoformat(),
        )

    return ZeroTrustEvaluationResult(
        policy_id=active_policy.policy_id,
        policy_version=active_policy.version,
        outcome="ALLOW",
        access_permitted=True,
        missing_signals=[],
        rationale=[
            f"Allowed: identity '{identity_id}' ({identity_tier}) satisfied MFA, device compliance, and low session risk for '{action}' on '{resource}'."
        ],
        evaluated_at=utcnow().isoformat(),
    )
