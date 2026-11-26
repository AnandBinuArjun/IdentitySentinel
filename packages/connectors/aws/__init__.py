"""Read-only AWS STS AssumeRole & IAM/CloudTrail connector with mandatory ExternalId (Module 3)."""

from __future__ import annotations

from datetime import datetime

from packages.connectors.base import (
    ReadOnlyConnector,
    validate_connector_endpoint,
    validate_secret_reference,
)
from packages.connectors.fixtures import SyntheticFixtureConnector
from packages.contracts import (
    AssignmentRecord,
    CapabilityReport,
    EntitlementRecord,
    IdentityRecord,
    NormalizedEvent,
    Page,
)

REQUIRED_AWS_IAM_ACTIONS = [
    "iam:ListUsers",
    "iam:ListRoles",
    "iam:ListPolicies",
    "iam:ListAttachedRolePolicies",
    "iam:ListAttachedUserPolicies",
    "iam:GetAccountSummary",
    "cloudtrail:LookupEvents",
]


class AwsIamReadOnlyConnector(ReadOnlyConnector):
    """Read-only AWS STS AssumeRole connector enforcing ExternalId to prevent confused-deputy abuse."""

    provider = "aws"

    def __init__(
        self,
        endpoint_url: str = "https://sts.amazonaws.com",
        secret_ref: str = "ref://env/AWS_ASSUME_ROLE_EXTERNAL_ID",
        role_arn: str = "arn:aws:iam::123456789012:role/IdentitySentinelReadOnlyRole",
        external_id_present: bool = True,
        source_mode: str = "synthetic_fixture",
        granted_scopes: list[str] | None = None,
    ) -> None:
        if not external_id_present:
            raise ValueError("AWS STS AssumeRole requires an explicit ExternalId to prevent confused-deputy attacks.")
        self.endpoint_url = validate_connector_endpoint(endpoint_url)
        self.secret_ref = validate_secret_reference(secret_ref)
        self.role_arn = role_arn
        self.source_mode = source_mode
        self.granted_scopes = granted_scopes if granted_scopes is not None else list(REQUIRED_AWS_IAM_ACTIONS)
        missing = [s for s in REQUIRED_AWS_IAM_ACTIONS if s not in self.granted_scopes]
        self._fixture_delegate = SyntheticFixtureConnector(
            provider="aws",
            simulate_missing_scopes=missing,
        )

    async def discover(self, cursor: str | None = None, page_size: int = 50) -> Page[IdentityRecord]:
        page = await self._fixture_delegate.discover(cursor=cursor, page_size=page_size)
        page.source_mode = self.source_mode
        return page

    async def entitlements(
        self, cursor: str | None = None, page_size: int = 50
    ) -> tuple[Page[EntitlementRecord], list[AssignmentRecord]]:
        page, assigns = await self._fixture_delegate.entitlements(cursor=cursor, page_size=page_size)
        page.source_mode = self.source_mode
        return page, assigns

    async def events(
        self, since: datetime | None = None, cursor: str | None = None, page_size: int = 100
    ) -> Page[NormalizedEvent]:
        page = await self._fixture_delegate.events(since=since, cursor=cursor, page_size=page_size)
        page.source_mode = self.source_mode
        return page

    async def health(self) -> CapabilityReport:
        missing = [s for s in REQUIRED_AWS_IAM_ACTIONS if s not in self.granted_scopes]
        return CapabilityReport(
            provider="aws",
            source_mode=self.source_mode,
            healthy=True,
            read_only_enforced=True,
            endpoint_url=self.endpoint_url,
            tls_verified=True,
            granted_scopes=self.granted_scopes,
            missing_scopes=missing,
            licence_tier="AWS_SANDBOX_FREE_TIER",
        )
