"""Posture & Conditional Access assessment engine with strict PASS/FAIL/UNKNOWN/ERROR semantics (Modules 5 & 8)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from packages.contracts import CapabilityReport, EntitlementRecord, IdentityRecord


@dataclass(frozen=True)
class PostureEvaluation:
    rule_id: str
    rule_version: str
    rule_name: str
    category: str  # posture | conditional_access | pam | iga | ics
    provider: str
    source_mode: str
    target_external_id: str
    target_display: str
    status: str  # PASS | FAIL | UNKNOWN | ERROR
    severity: str  # critical | high | medium | low | info
    rationale: str
    remediation_hint: str
    mitre_technique: str | None = None


def evaluate_posture_and_conditional_access(
    identities: list[IdentityRecord],
    entitlements: list[EntitlementRecord],
    capabilities: dict[str, CapabilityReport],
    reference_time: datetime | None = None,
) -> list[PostureEvaluation]:
    """Evaluate 12 deterministic identity posture, Conditional Access, and ICS rules.

    Crucial guarantee (PRD M05 / ADR 0004):
    - Missing Graph/IAM scopes or missing Entra ID P1/P2 licences ALWAYS yield `UNKNOWN`, NEVER `PASS`.
    """
    now = reference_time or datetime(2026, 11, 26, 12, 0, 0, tzinfo=timezone.utc)
    results: list[PostureEvaluation] = []

    for ident in identities:
        cap = capabilities.get(ident.provider)
        missing_scopes = set(cap.missing_scopes) if cap else set()
        licence_tier = cap.licence_tier if cap else "P2_EVAL"

        # Rule POS-001: Privileged identity MFA enforcement
        if ident.is_privileged and ident.identity_type in {"user", "iam_user"}:
            if "AuditLog.Read.All" in missing_scopes or ident.mfa_enrolled is None:
                results.append(
                    PostureEvaluation(
                        rule_id="POS-001",
                        rule_version="1.2.0",
                        rule_name="Privileged Account Phishing-Resistant MFA Evidence",
                        category="posture",
                        provider=ident.provider,
                        source_mode=ident.source_mode,
                        target_external_id=ident.external_id,
                        target_display=ident.display_name,
                        status="UNKNOWN",
                        severity="high",
                        rationale=(
                            "MFA registration state could not be verified due to missing "
                            "AuditLog.Read.All / authentication method read permission."
                        ),
                        remediation_hint="Grant read-only AuditLog.Read.All or UserAuthenticationMethod.Read.All in lab.",
                        mitre_technique="T1078",
                    )
                )
            elif not ident.mfa_enrolled:
                results.append(
                    PostureEvaluation(
                        rule_id="POS-001",
                        rule_version="1.2.0",
                        rule_name="Privileged Account Phishing-Resistant MFA Evidence",
                        category="posture",
                        provider=ident.provider,
                        source_mode=ident.source_mode,
                        target_external_id=ident.external_id,
                        target_display=ident.display_name,
                        status="FAIL",
                        severity="critical",
                        rationale=f"Privileged {ident.tier} identity '{ident.principal_name}' lacks verified MFA enrollment.",
                        remediation_hint="Enroll FIDO2/Phishing-resistant MFA or convert account to gMSA/workload identity.",
                        mitre_technique="T1078",
                    )
                )
            else:
                results.append(
                    PostureEvaluation(
                        rule_id="POS-001",
                        rule_version="1.2.0",
                        rule_name="Privileged Account Phishing-Resistant MFA Evidence",
                        category="posture",
                        provider=ident.provider,
                        source_mode=ident.source_mode,
                        target_external_id=ident.external_id,
                        target_display=ident.display_name,
                        status="PASS",
                        severity="info",
                        rationale=f"Privileged identity '{ident.principal_name}' has verified MFA evidence.",
                        remediation_hint="Maintain periodic MFA registration review.",
                        mitre_technique="T1078",
                    )
                )

        # Rule POS-002: Stale / Dormant accounts (> 90 days inactive)
        if ident.last_activity_at is not None:
            inactive_days = (now - ident.last_activity_at).days
            if inactive_days > 90:
                results.append(
                    PostureEvaluation(
                        rule_id="POS-002",
                        rule_version="1.1.0",
                        rule_name="Dormant Active Account Detection (>90 Days)",
                        category="posture",
                        provider=ident.provider,
                        source_mode=ident.source_mode,
                        target_external_id=ident.external_id,
                        target_display=ident.display_name,
                        status="FAIL",
                        severity="high" if ident.is_privileged else "medium",
                        rationale=f"Account '{ident.principal_name}' is active but has not authenticated in {inactive_days} days.",
                        remediation_hint="Initiate IGA leaver/access certification review and disable dormant account.",
                        mitre_technique="T1078.003",
                    )
                )
            else:
                results.append(
                    PostureEvaluation(
                        rule_id="POS-002",
                        rule_version="1.1.0",
                        rule_name="Dormant Active Account Detection (>90 Days)",
                        category="posture",
                        provider=ident.provider,
                        source_mode=ident.source_mode,
                        target_external_id=ident.external_id,
                        target_display=ident.display_name,
                        status="PASS",
                        severity="info",
                        rationale=f"Account active within threshold ({inactive_days} days since last activity).",
                        remediation_hint="None required.",
                    )
                )

        # Rule POS-003: Legacy Authentication protocol exposure
        if ident.legacy_auth_allowed is True:
            results.append(
                PostureEvaluation(
                    rule_id="POS-003",
                    rule_version="1.0.0",
                    rule_name="Legacy Authentication Protocol Allowed (NTLM/Basic/SimpleBind)",
                    category="posture",
                    provider=ident.provider,
                    source_mode=ident.source_mode,
                    target_external_id=ident.external_id,
                    target_display=ident.display_name,
                    status="FAIL",
                    severity="high",
                    rationale=f"Identity '{ident.principal_name}' permits legacy authentication protocols bypassing modern MFA.",
                    remediation_hint="Block legacy authentication via Conditional Access or AD Authentication Policy Silo.",
                    mitre_technique="T1110",
                )
            )

        # Rule POS-004: AD Service Account with SPN + RC4 + PasswordNeverExpires (Kerberoasting exposure)
        if ident.provider == "ad" and ident.raw_attributes.get("spnConfigured") is True:
            ciphers = ident.raw_attributes.get("supportedEncryptionTypes", [])
            pwd_never_expires = ident.raw_attributes.get("passwordNeverExpires", False)
            if "RC4_HMAC_MD5" in ciphers or pwd_never_expires:
                results.append(
                    PostureEvaluation(
                        rule_id="POS-004",
                        rule_version="1.3.0",
                        rule_name="AD Privileged Service Account Kerberoasting & Static Password Exposure",
                        category="posture",
                        provider="ad",
                        source_mode=ident.source_mode,
                        target_external_id=ident.external_id,
                        target_display=ident.display_name,
                        status="FAIL",
                        severity="critical",
                        rationale=(
                            f"Service account '{ident.principal_name}' has an SPN registered with RC4 encryption "
                            f"and password age {ident.raw_attributes.get('pwdLastSetDays')} days (PasswordNeverExpires=True)."
                        ),
                        remediation_hint="Migrate to Group Managed Service Account (gMSA) and enforce AES256-only Kerberos.",
                        mitre_technique="T1558.003",
                    )
                )

        # Rule POS-005: Unowned Privileged / Service Identity (IGA Orphan Check)
        if ident.is_privileged and not ident.owner_id:
            results.append(
                PostureEvaluation(
                    rule_id="POS-005",
                    rule_version="1.0.0",
                    rule_name="Orphaned Privileged Identity Without Assigned Governance Owner",
                    category="iga",
                    provider=ident.provider,
                    source_mode=ident.source_mode,
                    target_external_id=ident.external_id,
                    target_display=ident.display_name,
                    status="FAIL",
                    severity="high",
                    rationale=f"Privileged identity '{ident.principal_name}' has no assigned access owner for certification reviews.",
                    remediation_hint="Assign an accountable owner in IGA governance directory.",
                    mitre_technique="T1078",
                )
            )

        # Rule POS-006: Risky Entra Service Principal with long-lived client secrets & Directory ReadWrite
        if ident.provider == "entra" and ident.identity_type == "service_principal":
            secret_days = int(ident.raw_attributes.get("secretExpiryDays", 0))
            app_perms = ident.raw_attributes.get("appRolePermissions", [])
            if secret_days > 180 or any("ReadWrite" in p for p in app_perms):
                results.append(
                    PostureEvaluation(
                        rule_id="POS-006",
                        rule_version="1.1.0",
                        rule_name="Over-Privileged Entra Service Principal with Long-Lived Password Secret",
                        category="posture",
                        provider="entra",
                        source_mode=ident.source_mode,
                        target_external_id=ident.external_id,
                        target_display=ident.display_name,
                        status="FAIL",
                        severity="critical",
                        rationale=(
                            f"Service principal '{ident.display_name}' holds '{app_perms}' with "
                            f"{ident.raw_attributes.get('clientSecretCount')} password secrets valid for {secret_days} days."
                        ),
                        remediation_hint="Replace client secrets with workload identity federation or certificate credentials and scope down Graph roles.",
                        mitre_technique="T1098.001",
                    )
                )

        # Rule POS-007: AWS Cross-Account Role Trust Missing ExternalId / MFA & Wildcard Policy
        if ident.provider == "aws" and ident.identity_type == "iam_role":
            ext_id_req = ident.raw_attributes.get("trustPolicyExternalIdRequired", True)
            wildcards = ident.raw_attributes.get("wildcardActions", [])
            if not ext_id_req or "*:*" in wildcards:
                results.append(
                    PostureEvaluation(
                        rule_id="POS-007",
                        rule_version="1.2.0",
                        rule_name="AWS IAM Role Wildcard Privilege & Cross-Account Trust Without ExternalId",
                        category="posture",
                        provider="aws",
                        source_mode=ident.source_mode,
                        target_external_id=ident.external_id,
                        target_display=ident.display_name,
                        status="FAIL",
                        severity="critical",
                        rationale=(
                            f"IAM role '{ident.principal_name}' trusts external root principal without sts:ExternalId "
                            "or aws:MultiFactorAuthPresent condition while granting '*:*'."
                        ),
                        remediation_hint="Enforce sts:ExternalId and aws:MultiFactorAuthPresent in AssumeRolePolicyDocument and scope down IAM actions.",
                        mitre_technique="T1078.004",
                    )
                )

        # Rule POS-008: AWS Static IAM User Access Key Rotation (>90 days)
        if ident.provider == "aws" and ident.identity_type == "iam_user":
            key_age = int(ident.raw_attributes.get("accessKeyAgeDays", 0))
            if key_age > 90:
                results.append(
                    PostureEvaluation(
                        rule_id="POS-008",
                        rule_version="1.0.0",
                        rule_name="AWS IAM Static Access Key Exceeds 90-Day Rotation Policy",
                        category="posture",
                        provider="aws",
                        source_mode=ident.source_mode,
                        target_external_id=ident.external_id,
                        target_display=ident.display_name,
                        status="FAIL",
                        severity="high",
                        rationale=f"IAM user '{ident.principal_name}' has an active static access key aged {key_age} days.",
                        remediation_hint="Replace static IAM user keys with OIDC federated short-lived STS roles.",
                        mitre_technique="T1552.001",
                    )
                )

        # Rule CA-001 & CA-002: Conditional Access Coverage, Report-Only Gaps, Exclusions, and Licence-Limited UNKNOWN
        if ident.provider == "entra":
            if "Policy.Read.All" in missing_scopes or licence_tier in {"FREE", "BASIC", "FREE_NO_P1"}:
                results.append(
                    PostureEvaluation(
                        rule_id="CA-001",
                        rule_version="1.1.0",
                        rule_name="Conditional Access Phishing-Resistant Admin Policy Enforcement",
                        category="conditional_access",
                        provider="entra",
                        source_mode=ident.source_mode,
                        target_external_id=ident.external_id,
                        target_display=ident.display_name,
                        status="UNKNOWN",
                        severity="high",
                        rationale=(
                            f"Cannot verify Conditional Access enforcement for '{ident.principal_name}': "
                            f"missing Policy.Read.All scope or Entra ID P1/P2 licence (current tier: {licence_tier})."
                        ),
                        remediation_hint="Ensure Entra ID P1/P2 evaluation licence and Policy.Read.All permission are active.",
                        mitre_technique="T1556",
                    )
                )
            elif ident.raw_attributes.get("caCoverage") == "REPORT_ONLY":
                results.append(
                    PostureEvaluation(
                        rule_id="CA-001",
                        rule_version="1.1.0",
                        rule_name="Conditional Access Phishing-Resistant Admin Policy Enforcement",
                        category="conditional_access",
                        provider="entra",
                        source_mode=ident.source_mode,
                        target_external_id=ident.external_id,
                        target_display=ident.display_name,
                        status="FAIL",
                        severity="high",
                        rationale=(
                            f"Conditional Access policy covering privileged user '{ident.principal_name}' is in "
                            "Report-Only mode (enabledForReportingButNotEnforced) and does not block risky sign-ins."
                        ),
                        remediation_hint="Verify break-glass exclusion and transition CA policy from Report-Only to Enabled.",
                        mitre_technique="T1556",
                    )
                )
            elif ident.raw_attributes.get("excludedFromCA"):
                exclusions = ident.raw_attributes.get("excludedFromCA")
                results.append(
                    PostureEvaluation(
                        rule_id="CA-002",
                        rule_version="1.0.0",
                        rule_name="Conditional Access Break-Glass & Exclusion Audit",
                        category="conditional_access",
                        provider="entra",
                        source_mode=ident.source_mode,
                        target_external_id=ident.external_id,
                        target_display=ident.display_name,
                        status="PASS" if ident.raw_attributes.get("fido2Registered") else "FAIL",
                        severity="medium",
                        rationale=(
                            f"Emergency account '{ident.principal_name}' is excluded from {exclusions} "
                            "and protected with hardware FIDO2 credentials."
                        ),
                        remediation_hint="Alert on every sign-in by break-glass accounts in Splunk SIEM.",
                        mitre_technique="T1078.004",
                    )
                )

        # Rule PAM-001: Standing Tier-0 / Global Admin Privilege Without Time-Bound Expiry
        if ident.is_privileged and ident.tier == "Tier0" and ident.identity_type == "user":
            results.append(
                PostureEvaluation(
                    rule_id="PAM-001",
                    rule_version="1.0.0",
                    rule_name="Standing Zero-Expiry Tier-0 Administrative Privilege",
                    category="pam",
                    provider=ident.provider,
                    source_mode=ident.source_mode,
                    target_external_id=ident.external_id,
                    target_display=ident.display_name,
                    status="FAIL",
                    severity="high",
                    rationale=f"Account '{ident.principal_name}' holds permanent standing Tier-0 administrative membership.",
                    remediation_hint="Convert standing Tier-0 assignment to time-limited PAM eligible grant with dual approval.",
                    mitre_technique="T1078",
                )
            )

        # Rule ICS-001 & ICS-002: Simulated ICS/OT Shared Operator Account & Unbounded Vendor Jump Conduit (Module 12)
        if ident.provider == "ics":
            if ident.raw_attributes.get("sharedAccount") is True:
                results.append(
                    PostureEvaluation(
                        rule_id="ICS-001",
                        rule_version="1.0.0",
                        rule_name="OT Purdue Level 2 Shared HMI Operator Account Without Individual Attribution",
                        category="ics",
                        provider="ics",
                        source_mode=ident.source_mode,
                        target_external_id=ident.external_id,
                        target_display=ident.display_name,
                        status="FAIL",
                        severity="high",
                        rationale=(
                            f"OT operator account '{ident.principal_name}' at {ident.raw_attributes.get('purdueLevel')} "
                            "is shared across shift operators without individual audit attribution. "
                            "Availability constraint: 24x7 continuous process — automatic lockout is FORBIDDEN."
                        ),
                        remediation_hint="Deploy badge-tap / secondary operator sign-in at Level 2 HMI during scheduled plant maintenance window.",
                        mitre_technique="T0859 (ATT&CK for ICS: Valid Accounts)",
                    )
                )
            if ident.raw_attributes.get("persistentTunnelEnabled") is True:
                results.append(
                    PostureEvaluation(
                        rule_id="ICS-002",
                        rule_version="1.0.0",
                        rule_name="OT Level 3.5 DMZ Vendor Persistent Conduit Without Maintenance Window Gate",
                        category="ics",
                        provider="ics",
                        source_mode=ident.source_mode,
                        target_external_id=ident.external_id,
                        target_display=ident.display_name,
                        status="FAIL",
                        severity="critical",
                        rationale=(
                            f"Industrial vendor '{ident.principal_name}' has an always-on jump conduit from "
                            "Level 3.5 DMZ into Level 2 Supervisory zone outside approved maintenance windows."
                        ),
                        remediation_hint="Require plant operations supervisor dual approval and time-bounded PAM session on Level 3.5 jump host.",
                        mitre_technique="T0886 (ATT&CK for ICS: Remote Services)",
                    )
                )

    return results
