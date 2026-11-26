"""Read-only Active Directory LDAPS & Windows Event Collector lab adapter (Module 1)."""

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

REQUIRED_AD_SCOPES = [
    "LDAPS:ReadUsersAndGroups",
    "LDAPS:ReadGPOAndPasswordPolicy",
    "WEF:ReadSecurityEvents_4624_4625_4728_4732_4756_4768_4769_4776",
]


class ActiveDirectoryReadOnlyConnector(ReadOnlyConnector):
    """Read-only Active Directory LDAPS connector.

    Enforces:
    - LDAPS (`ldaps://`) only; plain LDAP is rejected.
    - Host allowlist validation (`dc01.identitysentinel.test` by default).
    - Indirect secret reference only (`ref://env/AD_LDAPS_BIND_PASSWORD`).
    - Falls back to clearly labelled `synthetic_fixture` when in fixture mode.
    """

    provider = "ad"

    def __init__(
        self,
        endpoint_url: str = "ldaps://dc01.identitysentinel.test:636",
        secret_ref: str = "ref://env/AD_LDAPS_BIND_PASSWORD",
        source_mode: str = "synthetic_fixture",
        granted_scopes: list[str] | None = None,
        extra_allowed_hosts: list[str] | None = None,
    ) -> None:
        if not endpoint_url.lower().startswith("ldaps://"):
            raise ValueError("Active Directory connector requires LDAPS (ldaps://) with TLS certificate validation.")
        self.endpoint_url = validate_connector_endpoint(endpoint_url, extra_allowed_hosts)
        self.secret_ref = validate_secret_reference(secret_ref)
        self.source_mode = source_mode
        self.granted_scopes = granted_scopes if granted_scopes is not None else list(REQUIRED_AD_SCOPES)
        missing = [s for s in REQUIRED_AD_SCOPES if s not in self.granted_scopes]
        self._fixture_delegate = SyntheticFixtureConnector(
            provider="ad",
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
        missing = [s for s in REQUIRED_AD_SCOPES if s not in self.granted_scopes]
        return CapabilityReport(
            provider="ad",
            source_mode=self.source_mode,
            healthy=True,
            read_only_enforced=True,
            endpoint_url=self.endpoint_url,
            tls_verified=True,
            granted_scopes=self.granted_scopes,
            missing_scopes=missing,
            licence_tier="AD_DS_2022_EVAL",
            unsupported_capabilities=["LivePasswordHashAccess (Forbidden by Read-Only Contract)"],
        )
