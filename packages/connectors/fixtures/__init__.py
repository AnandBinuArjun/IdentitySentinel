"""Deterministic synthetic fixture datasets for AD DS, Entra ID, AWS IAM, Wazuh/Zeek, and ICS/OT."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from packages.connectors.base import ReadOnlyConnector
from packages.contracts import (
    AssignmentRecord,
    CapabilityReport,
    EntitlementRecord,
    IdentityRecord,
    NormalizedEvent,
    Page,
)


def _base_time() -> datetime:
    return datetime(2026, 11, 26, 12, 0, 0, tzinfo=timezone.utc)


def get_synthetic_identities() -> list[IdentityRecord]:
    now = _base_time()
    return [
        # --- Active Directory (identitysentinel.test) ---
        IdentityRecord(
            provider="ad",
            source_mode="synthetic_fixture",
            external_id="S-1-5-21-384920192-1001",
            principal_name="adm.marcus.vance@identitysentinel.test",
            display_name="Marcus Vance (Tier-0 Domain Admin)",
            identity_type="user",
            status="active",
            is_privileged=True,
            tier="Tier0",
            mfa_enrolled=True,
            legacy_auth_allowed=False,
            last_activity_at=now - timedelta(hours=2),
            owner_id="secops-lead@identitysentinel.test",
            department="Core Infrastructure",
            raw_attributes={
                "distinguishedName": "CN=adm.marcus.vance,OU=Tier0-Admins,DC=identitysentinel,DC=test",
                "adminCount": 1,
                "pwdLastSetDays": 18,
                "passwordNeverExpires": False,
                "spnConfigured": False,
            },
        ),
        IdentityRecord(
            provider="ad",
            source_mode="synthetic_fixture",
            external_id="S-1-5-21-384920192-1002",
            principal_name="svc.backup.exec@identitysentinel.test",
            display_name="Legacy Backup Service Account",
            identity_type="user",
            status="active",
            is_privileged=True,
            tier="Tier0",
            mfa_enrolled=False,
            legacy_auth_allowed=True,
            last_activity_at=now - timedelta(days=112),
            owner_id=None,
            department="IT Operations",
            raw_attributes={
                "distinguishedName": "CN=svc.backup.exec,OU=ServiceAccounts,DC=identitysentinel,DC=test",
                "adminCount": 1,
                "pwdLastSetDays": 410,
                "passwordNeverExpires": True,
                "spnConfigured": True,
                "supportedEncryptionTypes": ["RC4_HMAC_MD5", "AES256"],
            },
        ),
        IdentityRecord(
            provider="ad",
            source_mode="synthetic_fixture",
            external_id="S-1-5-21-384920192-1003",
            principal_name="elena.rostova@identitysentinel.test",
            display_name="Elena Rostova (Finance Analyst)",
            identity_type="user",
            status="active",
            is_privileged=False,
            tier="Tier2",
            mfa_enrolled=True,
            legacy_auth_allowed=False,
            last_activity_at=now - timedelta(hours=5),
            owner_id="finance-mgr@identitysentinel.test",
            department="Finance",
            raw_attributes={
                "distinguishedName": "CN=elena.rostova,OU=Users,DC=identitysentinel,DC=test",
                "nestedPathGroup": "SG-Helpdesk-Nested",
            },
        ),
        IdentityRecord(
            provider="ad",
            source_mode="synthetic_fixture",
            external_id="S-1-5-21-384920192-1004",
            principal_name="dormant.contractor09@identitysentinel.test",
            display_name="Former Contractor 09 (Dormant)",
            identity_type="user",
            status="active",
            is_privileged=False,
            tier="Tier2",
            mfa_enrolled=False,
            legacy_auth_allowed=True,
            last_activity_at=now - timedelta(days=145),
            owner_id=None,
            department="External Vendors",
            raw_attributes={
                "distinguishedName": "CN=dormant.contractor09,OU=Contractors,DC=identitysentinel,DC=test",
                "accountExpires": None,
            },
        ),
        IdentityRecord(
            provider="ad",
            source_mode="synthetic_fixture",
            external_id="S-1-5-21-384920192-2101",
            principal_name="DC01$@identitysentinel.test",
            display_name="DC01 Domain Controller Host",
            identity_type="computer",
            status="active",
            is_privileged=True,
            tier="Tier0",
            mfa_enrolled=None,
            legacy_auth_allowed=False,
            last_activity_at=now - timedelta(minutes=5),
            owner_id="secops-lead@identitysentinel.test",
            department="Core Infrastructure",
            raw_attributes={"operatingSystem": "Windows Server 2022 Datacenter Evaluation", "unconstrainedDelegation": True},
        ),
        # --- Microsoft Entra ID ---
        IdentityRecord(
            provider="entra",
            source_mode="synthetic_fixture",
            external_id="entra-usr-8801-globaladmin",
            principal_name="ga.breakglass01@identitysentinel.onmicrosoft.com",
            display_name="Emergency Break-Glass Account 01",
            identity_type="user",
            status="active",
            is_privileged=True,
            tier="Tier0",
            mfa_enrolled=True,
            legacy_auth_allowed=False,
            last_activity_at=now - timedelta(days=25),
            owner_id="ciso-office@identitysentinel.test",
            department="Security Engineering",
            raw_attributes={
                "userType": "Member",
                "fido2Registered": True,
                "excludedFromCA": ["CA-002-Block-Legacy-Auth"],
                "assignedPlan": "Entra_ID_P2_Eval",
            },
        ),
        IdentityRecord(
            provider="entra",
            source_mode="synthetic_fixture",
            external_id="entra-usr-8802-cloudadmin",
            principal_name="devon.kerr@identitysentinel.onmicrosoft.com",
            display_name="Devon Kerr (Cloud Identity Engineer)",
            identity_type="user",
            status="active",
            is_privileged=True,
            tier="Tier1",
            mfa_enrolled=False,
            legacy_auth_allowed=True,
            last_activity_at=now - timedelta(hours=1),
            owner_id="iam-lead@identitysentinel.test",
            department="Identity Engineering",
            raw_attributes={
                "userType": "Member",
                "caCoverage": "REPORT_ONLY",
                "standingGlobalAdmin": True,
            },
        ),
        IdentityRecord(
            provider="entra",
            source_mode="synthetic_fixture",
            external_id="entra-sp-9901-cicd-sync",
            principal_name="spn://entra-directory-Automation-prod",
            display_name="Directory Automation Service Principal",
            identity_type="service_principal",
            status="active",
            is_privileged=True,
            tier="Tier0",
            mfa_enrolled=None,
            legacy_auth_allowed=False,
            last_activity_at=now - timedelta(minutes=35),
            owner_id=None,
            department="Platform DevOps",
            raw_attributes={
                "appId": "4491820a-112b-4c9e-9901-abcdef123456",
                "credentialType": "client_secret",
                "secretExpiryDays": 730,
                "clientSecretCount": 3,
                "appRolePermissions": ["Directory.ReadWrite.All", "RoleManagement.ReadWrite.Directory"],
            },
        ),
        # --- AWS IAM ---
        IdentityRecord(
            provider="aws",
            source_mode="synthetic_fixture",
            external_id="arn:aws:iam::123456789012:role/OrganizationAccountAccessRole",
            principal_name="OrganizationAccountAccessRole",
            display_name="AWS Sandbox Admin Role (Wildcard)",
            identity_type="iam_role",
            status="active",
            is_privileged=True,
            tier="Tier0",
            mfa_enrolled=None,
            legacy_auth_allowed=False,
            last_activity_at=now - timedelta(hours=4),
            owner_id="cloud-arch@identitysentinel.test",
            department="Cloud Platform",
            raw_attributes={
                "trustPolicyExternalIdRequired": False,
                "trustPolicyMfaRequired": False,
                "trustedPrincipals": ["arn:aws:iam::123456789012:root", "arn:aws:iam::999888777666:root"],
                "wildcardActions": ["*:*"],
            },
        ),
        IdentityRecord(
            provider="aws",
            source_mode="synthetic_fixture",
            external_id="arn:aws:iam::123456789012:user/ci-deployer-bot",
            principal_name="ci-deployer-bot",
            display_name="Legacy Static IAM Deployer User",
            identity_type="iam_user",
            status="active",
            is_privileged=True,
            tier="Tier1",
            mfa_enrolled=False,
            legacy_auth_allowed=True,
            last_activity_at=now - timedelta(days=98),
            owner_id=None,
            department="Release Engineering",
            raw_attributes={
                "accessKeyAgeDays": 240,
                "consolePasswordEnabled": True,
                "attachedPolicies": ["AdministratorAccess"],
            },
        ),
        # --- Simulated ICS / OT Identity Domain (Module 12) ---
        IdentityRecord(
            provider="ics",
            source_mode="synthetic_fixture",
            external_id="ics-op-substation-04",
            principal_name="ot.shift.operator04@scada-sim.identitysentinel.test",
            display_name="HMI Shift Operator 04 (Purdue Level 2)",
            identity_type="ot_operator",
            status="active",
            is_privileged=True,
            tier="OT",
            mfa_enrolled=False,
            legacy_auth_allowed=True,
            last_activity_at=now - timedelta(minutes=15),
            owner_id="plant-operations-lead@identitysentinel.test",
            department="Substation Operations",
            raw_attributes={
                "purdueLevel": "Level 2 - Supervisory HMI",
                "sharedAccount": True,
                "safetyCritical": True,
                "availabilityConstraint": "24x7_CONTINUOUS_PROCESS_NO_AUTO_LOCKOUT",
            },
        ),
        IdentityRecord(
            provider="ics",
            source_mode="synthetic_fixture",
            external_id="ics-vendor-turbine-maint",
            principal_name="vendor.siemens.sim@dmz-jump.identitysentinel.test",
            display_name="Remote Turbine Maintenance Vendor (Purdue Level 3.5 DMZ)",
            identity_type="ot_vendor",
            status="active",
            is_privileged=True,
            tier="OT",
            mfa_enrolled=False,
            legacy_auth_allowed=True,
            last_activity_at=now - timedelta(hours=1),
            owner_id="ot-security-mgr@identitysentinel.test",
            department="External Industrial Vendors",
            raw_attributes={
                "purdueLevel": "Level 3.5 -> Level 2 Jump Conduit",
                "persistentTunnelEnabled": True,
                "timeBoundWindowEnforced": False,
                "safetyCritical": True,
            },
        ),
    ]


def get_synthetic_entitlements_and_assignments() -> tuple[list[EntitlementRecord], list[AssignmentRecord]]:
    entitlements = [
        EntitlementRecord(
            provider="ad",
            external_id="S-1-5-21-384920192-512",
            name="Domain Admins",
            entitlement_type="ad_group",
            resource_scope="DC=identitysentinel,DC=test",
            privilege_level="critical",
            is_wildcard=True,
            permissions=["FullDomainControl", "DCSync", "GPOLinkWrite"],
        ),
        EntitlementRecord(
            provider="ad",
            external_id="S-1-5-21-384920192-551",
            name="Backup Operators",
            entitlement_type="ad_group",
            resource_scope="DC=identitysentinel,DC=test",
            privilege_level="critical",
            is_wildcard=False,
            permissions=["SeBackupPrivilege", "SeRestorePrivilege"],
        ),
        EntitlementRecord(
            provider="ad",
            external_id="S-1-5-21-384920192-3100",
            name="SG-Helpdesk-Nested",
            entitlement_type="ad_group",
            resource_scope="OU=Servers,DC=identitysentinel,DC=test",
            privilege_level="medium",
            is_wildcard=False,
            permissions=["ResetUserPassword", "NestedIntoBackupOperators"],
        ),
        EntitlementRecord(
            provider="ad",
            external_id="S-1-5-21-384920192-3200",
            name="SG-Finance-AP-Approvers",
            entitlement_type="ad_group",
            resource_scope="ERP-AccountsPayable",
            privilege_level="high",
            is_wildcard=False,
            permissions=["ERP:ApproveWireTransfer"],
        ),
        EntitlementRecord(
            provider="ad",
            external_id="S-1-5-21-384920192-3201",
            name="SG-Finance-Vendor-Creators",
            entitlement_type="ad_group",
            resource_scope="ERP-VendorMaster",
            privilege_level="high",
            is_wildcard=False,
            permissions=["ERP:CreatePayeeAccount"],
        ),
        EntitlementRecord(
            provider="entra",
            external_id="62e90394-69f5-4237-9190-012177145e10",
            name="Global Administrator",
            entitlement_type="entra_directory_role",
            resource_scope="/",
            privilege_level="critical",
            is_wildcard=True,
            permissions=["microsoft.directory/*"],
        ),
        EntitlementRecord(
            provider="entra",
            external_id="194ae4cb-b126-40b2-bd5b-6091b380977d",
            name="Privileged Role Administrator",
            entitlement_type="entra_directory_role",
            resource_scope="/",
            privilege_level="critical",
            is_wildcard=True,
            permissions=["microsoft.directory/roleAssignments/*"],
        ),
        EntitlementRecord(
            provider="aws",
            external_id="arn:aws:iam::aws:policy/AdministratorAccess",
            name="AdministratorAccess",
            entitlement_type="aws_iam_policy",
            resource_scope="arn:aws:*:*:123456789012:*",
            privilege_level="critical",
            is_wildcard=True,
            permissions=["*:*"],
        ),
        EntitlementRecord(
            provider="ics",
            external_id="ics-zone-l2-hmi-control",
            name="Purdue Level 2 HMI Historian & Breaker Control",
            entitlement_type="ot_zone_access",
            resource_scope="OT-Zone-Substation-L2",
            privilege_level="critical",
            is_wildcard=False,
            permissions=["HMI:SetpointRead", "HMI:BreakerTripProposal", "EngineeringWorkstation:RDP"],
        ),
    ]

    assignments = [
        AssignmentRecord(
            provider="ad",
            identity_external_id="S-1-5-21-384920192-1001",
            entitlement_external_id="S-1-5-21-384920192-512",
            assignment_type="standing",
            granted_by="system-bootstrap",
            raw_evidence={"groupName": "Domain Admins", "directMember": True},
        ),
        AssignmentRecord(
            provider="ad",
            identity_external_id="S-1-5-21-384920192-1002",
            entitlement_external_id="S-1-5-21-384920192-551",
            assignment_type="standing",
            granted_by="legacy-migration",
            raw_evidence={"groupName": "Backup Operators", "directMember": True},
        ),
        # Elena is in SG-Helpdesk-Nested (which nests into Backup Operators -> Tier0 escalation path)
        AssignmentRecord(
            provider="ad",
            identity_external_id="S-1-5-21-384920192-1003",
            entitlement_external_id="S-1-5-21-384920192-3100",
            assignment_type="standing",
            granted_by="it-helpdesk-mgr",
            raw_evidence={"groupName": "SG-Helpdesk-Nested", "nestedTarget": "S-1-5-21-384920192-551"},
        ),
        AssignmentRecord(
            provider="ad",
            identity_external_id="S-1-5-21-384920192-1003",
            entitlement_external_id="S-1-5-21-384920192-3200",
            assignment_type="standing",
            granted_by="finance-mgr",
            raw_evidence={"groupName": "SG-Finance-AP-Approvers"},
        ),
        # Entra standing Global Admin & App Roles
        AssignmentRecord(
            provider="entra",
            identity_external_id="entra-usr-8801-globaladmin",
            entitlement_external_id="62e90394-69f5-4237-9190-012177145e10",
            assignment_type="standing",
            granted_by="tenant-init",
            raw_evidence={"role": "Global Administrator", "breakGlass": True},
        ),
        AssignmentRecord(
            provider="entra",
            identity_external_id="entra-usr-8802-cloudadmin",
            entitlement_external_id="62e90394-69f5-4237-9190-012177145e10",
            assignment_type="standing",
            granted_by="entra-sp-9901-cicd-sync",
            raw_evidence={"role": "Global Administrator", "pimEligible": False},
        ),
        AssignmentRecord(
            provider="entra",
            identity_external_id="entra-sp-9901-cicd-sync",
            entitlement_external_id="194ae4cb-b126-40b2-bd5b-6091b380977d",
            assignment_type="standing",
            granted_by="entra-usr-8802-cloudadmin",
            raw_evidence={"appRole": "Privileged Role Administrator"},
        ),
        # AWS IAM assignments
        AssignmentRecord(
            provider="aws",
            identity_external_id="arn:aws:iam::123456789012:role/OrganizationAccountAccessRole",
            entitlement_external_id="arn:aws:iam::aws:policy/AdministratorAccess",
            assignment_type="standing",
            granted_by="aws-organizations",
            raw_evidence={"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
        ),
        AssignmentRecord(
            provider="aws",
            identity_external_id="arn:aws:iam::123456789012:user/ci-deployer-bot",
            entitlement_external_id="arn:aws:iam::aws:policy/AdministratorAccess",
            assignment_type="standing",
            granted_by="manual-console",
            raw_evidence={"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
        ),
        # ICS/OT zone assignments
        AssignmentRecord(
            provider="ics",
            identity_external_id="ics-op-substation-04",
            entitlement_external_id="ics-zone-l2-hmi-control",
            assignment_type="standing",
            granted_by="plant-engineer",
            raw_evidence={"purdueConduit": "L2-Local-HMI"},
        ),
        AssignmentRecord(
            provider="ics",
            identity_external_id="ics-vendor-turbine-maint",
            entitlement_external_id="ics-zone-l2-hmi-control",
            assignment_type="standing",
            granted_by="legacy-vendor-contract",
            raw_evidence={"purdueConduit": "L3.5-DMZ-to-L2-Unrestricted-Jump"},
        ),
    ]
    return entitlements, assignments


def get_synthetic_events() -> list[NormalizedEvent]:
    now = _base_time()
    events: list[NormalizedEvent] = []

    # 1. Brute-force sequence (5 failed logins followed by 1 anomalous success on Elena Rostova)
    for i in range(1, 6):
        events.append(
            NormalizedEvent(
                provider="ad",
                source_type="windows_security_4625",
                source_mode="synthetic_fixture",
                provider_event_id=f"ad-ev-4625-bf-{i}",
                actor_id="elena.rostova@identitysentinel.test",
                actor_display="Elena Rostova (Finance Analyst)",
                target_id="DC01$@identitysentinel.test",
                target_display="DC01 Domain Controller",
                action="login",
                outcome="failure",
                ip_address="10.77.0.214",
                device_id="UNKNOWN-WORKSTATION-99",
                auth_protocol="NTLM_V2",
                observed_at=now - timedelta(minutes=25 - i),
                redacted_payload={"winEventId": 4625, "subStatus": "0xC000006A", "logonType": 3},
            )
        )
    events.append(
        NormalizedEvent(
            provider="ad",
            source_type="windows_security_4624",
            source_mode="synthetic_fixture",
            provider_event_id="ad-ev-4624-bf-success",
            actor_id="elena.rostova@identitysentinel.test",
            actor_display="Elena Rostova (Finance Analyst)",
            target_id="DC01$@identitysentinel.test",
            target_display="DC01 Domain Controller",
            action="login",
            outcome="success",
            ip_address="10.77.0.214",
            device_id="UNKNOWN-WORKSTATION-99",
            auth_protocol="NTLM_V2",
            observed_at=now - timedelta(minutes=19),
            redacted_payload={"winEventId": 4624, "logonType": 3, "authPackage": "NTLM"},
        )
    )

    # 2. Privileged group addition in AD (Event 4728 / 4732)
    events.append(
        NormalizedEvent(
            provider="ad",
            source_type="windows_security_4728",
            source_mode="synthetic_fixture",
            provider_event_id="ad-ev-4728-priv-add-01",
            actor_id="svc.backup.exec@identitysentinel.test",
            actor_display="Legacy Backup Service Account",
            target_id="elena.rostova@identitysentinel.test",
            target_display="Domain Admins <- elena.rostova",
            action="privileged_group_add",
            outcome="success",
            ip_address="10.77.0.45",
            device_id="WS01.identitysentinel.test",
            auth_protocol="Kerberos",
            observed_at=now - timedelta(minutes=14),
            redacted_payload={"winEventId": 4728, "groupName": "Domain Admins", "groupSid": "S-1-5-21-384920192-512"},
        )
    )

    # 3. Entra ID new application client secret added & policy weakening
    events.append(
        NormalizedEvent(
            provider="entra",
            source_type="entra_directory_audit",
            source_mode="synthetic_fixture",
            provider_event_id="entra-ev-cred-add-901",
            actor_id="devon.kerr@identitysentinel.onmicrosoft.com",
            actor_display="Devon Kerr (Cloud Identity Engineer)",
            target_id="spn://entra-directory-Automation-prod",
            target_display="Directory Automation Service Principal",
            action="app_credential_added",
            outcome="success",
            ip_address="198.51.100.42",
            device_id="UNMANAGED-MACOS-14",
            auth_protocol="OIDC_REST",
            observed_at=now - timedelta(minutes=12),
            redacted_payload={"activityDisplayName": "Update application - Certificates and secrets management", "keyType": "Password"},
        )
    )
    events.append(
        NormalizedEvent(
            provider="entra",
            source_type="entra_directory_audit",
            source_mode="synthetic_fixture",
            provider_event_id="entra-ev-ca-weaken-902",
            actor_id="devon.kerr@identitysentinel.onmicrosoft.com",
            actor_display="Devon Kerr (Cloud Identity Engineer)",
            target_id="CA-001-Require-Phishing-Resistant-MFA-Admins",
            target_display="CA-001-Require-Phishing-Resistant-MFA-Admins",
            action="conditional_access_policy_weakened",
            outcome="success",
            ip_address="198.51.100.42",
            device_id="UNMANAGED-MACOS-14",
            auth_protocol="OIDC_REST",
            observed_at=now - timedelta(minutes=10),
            redacted_payload={"oldState": "enabled", "newState": "enabledForReportingButNotEnforced"},
        )
    )

    # 4. Dormant account sudden activity + Legacy Auth
    events.append(
        NormalizedEvent(
            provider="ad",
            source_type="windows_security_4624",
            source_mode="synthetic_fixture",
            provider_event_id="ad-ev-dormant-wake-701",
            actor_id="dormant.contractor09@identitysentinel.test",
            actor_display="Former Contractor 09 (Dormant)",
            target_id="DC01$@identitysentinel.test",
            target_display="DC01 Domain Controller",
            action="dormant_account_login",
            outcome="success",
            ip_address="10.77.0.250",
            device_id="VPN-POOL-NODE-11",
            auth_protocol="LDAP_SIMPLE_BIND_LEGACY",
            observed_at=now - timedelta(minutes=8),
            redacted_payload={"dormantDaysPrior": 145, "legacyProtocol": True},
        )
    )

    # 5. AWS anomalous cross-account AssumeRole without MFA
    events.append(
        NormalizedEvent(
            provider="aws",
            source_type="cloudtrail_sts",
            source_mode="synthetic_fixture",
            provider_event_id="aws-ct-assumerole-301",
            actor_id="arn:aws:iam::999888777666:root",
            actor_display="External Partner Account Root",
            target_id="arn:aws:iam::123456789012:role/OrganizationAccountAccessRole",
            target_display="OrganizationAccountAccessRole",
            action="sts_assume_role_no_mfa",
            outcome="success",
            ip_address="203.0.113.88",
            device_id="aws-cli/2.15",
            auth_protocol="AWS_SIGV4",
            observed_at=now - timedelta(minutes=6),
            redacted_payload={"mfaAuthenticated": "false", "externalIdProvided": False},
        )
    )

    # 6. Simulated ICS/OT vendor out-of-window engineering workstation jump
    events.append(
        NormalizedEvent(
            provider="ics",
            source_type="ot_conduit_gateway_log",
            source_mode="synthetic_fixture",
            provider_event_id="ics-ev-vendor-jump-501",
            actor_id="vendor.siemens.sim@dmz-jump.identitysentinel.test",
            actor_display="Remote Turbine Maintenance Vendor (Purdue Level 3.5 DMZ)",
            target_id="OT-Zone-Substation-L2-EWS01",
            target_display="Purdue Level 2 Engineering Workstation EWS01",
            action="ot_unapproved_maintenance_jump",
            outcome="success",
            ip_address="172.16.35.90",
            device_id="DMZ-JUMP-CONDUIT-01",
            auth_protocol="RDP_NLA_DISABLED",
            observed_at=now - timedelta(minutes=4),
            redacted_payload={
                "purdueSource": "Level 3.5",
                "purdueTarget": "Level 2",
                "changeWindowActive": False,
                "safetySystemTag": "SIS-TURBINE-02",
            },
        )
    )
    return events


class SyntheticFixtureConnector(ReadOnlyConnector):
    """Deterministic read-only fixture connector supporting pagination and capability simulation."""

    def __init__(
        self,
        provider: str = "fixtures",
        simulate_missing_scopes: list[str] | None = None,
        licence_tier: str = "P2_EVAL",
    ) -> None:
        self.provider = provider
        self.source_mode = "synthetic_fixture"
        self.simulate_missing_scopes = simulate_missing_scopes or []
        self.licence_tier = licence_tier

    async def discover(self, cursor: str | None = None, page_size: int = 50) -> Page[IdentityRecord]:
        all_items = get_synthetic_identities()
        if self.provider not in {"fixtures", "all"}:
            all_items = [i for i in all_items if i.provider == self.provider]

        start = int(cursor) if cursor and cursor.isdigit() else 0
        sliced = all_items[start : start + page_size]
        next_cursor = str(start + page_size) if (start + page_size) < len(all_items) else None

        warnings: list[str] = []
        completeness = 100.0
        if self.simulate_missing_scopes:
            completeness = 75.0
            warnings.append(
                f"Missing provider scopes {self.simulate_missing_scopes}: MFA/sign-in attributes marked UNKNOWN."
            )
            for item in sliced:
                item.mfa_enrolled = None

        return Page[IdentityRecord](
            items=sliced,
            next_cursor=next_cursor,
            source_provider=self.provider,
            source_mode=self.source_mode,
            completeness_pct=completeness,
            warnings=warnings,
        )

    async def entitlements(
        self, cursor: str | None = None, page_size: int = 50
    ) -> tuple[Page[EntitlementRecord], list[AssignmentRecord]]:
        ents, assigns = get_synthetic_entitlements_and_assignments()
        if self.provider not in {"fixtures", "all"}:
            ents = [e for e in ents if e.provider == self.provider]
            assigns = [a for a in assigns if a.provider == self.provider]

        start = int(cursor) if cursor and cursor.isdigit() else 0
        sliced = ents[start : start + page_size]
        next_cursor = str(start + page_size) if (start + page_size) < len(ents) else None
        return (
            Page[EntitlementRecord](
                items=sliced,
                next_cursor=next_cursor,
                source_provider=self.provider,
                source_mode=self.source_mode,
            ),
            assigns,
        )

    async def events(
        self, since: datetime | None = None, cursor: str | None = None, page_size: int = 100
    ) -> Page[NormalizedEvent]:
        all_events = get_synthetic_events()
        if self.provider not in {"fixtures", "all"}:
            all_events = [e for e in all_events if e.provider == self.provider]
        if since is not None:
            all_events = [e for e in all_events if e.observed_at >= since]

        start = int(cursor) if cursor and cursor.isdigit() else 0
        sliced = all_events[start : start + page_size]
        next_cursor = str(start + page_size) if (start + page_size) < len(all_events) else None
        return Page[NormalizedEvent](
            items=sliced,
            next_cursor=next_cursor,
            source_provider=self.provider,
            source_mode=self.source_mode,
        )

    async def health(self) -> CapabilityReport:
        default_scopes = [
            "User.Read.All",
            "Group.Read.All",
            "Application.Read.All",
            "RoleManagement.Read.Directory",
            "Policy.Read.All",
            "AuditLog.Read.All",
        ]
        granted = [s for s in default_scopes if s not in self.simulate_missing_scopes]
        unsupported = []
        if self.licence_tier == "FREE_NO_P1":
            unsupported.append("ConditionalAccessPolicyEvaluation (Requires Entra ID P1/P2)")
        return CapabilityReport(
            provider=self.provider,
            source_mode=self.source_mode,
            healthy=True,
            read_only_enforced=True,
            endpoint_url="fixture://synthetic.local/identitysentinel",
            tls_verified=True,
            granted_scopes=granted,
            missing_scopes=self.simulate_missing_scopes,
            licence_tier=self.licence_tier,
            unsupported_capabilities=unsupported,
        )
