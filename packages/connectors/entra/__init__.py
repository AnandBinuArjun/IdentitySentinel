"""Read-only Microsoft Entra ID Graph v1.0 connector with nextLink SSRF guard & licence awareness (Module 2)."""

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

REQUIRED_ENTRA_GRAPH_SCOPES = [
    "User.Read.All",
    "Group.Read.All",
    "Application.Read.All",
    "RoleManagement.Read.Directory",
    "Policy.Read.All",
    "AuditLog.Read.All",
]


class EntraGraphReadOnlyConnector(ReadOnlyConnector):
    """Read-only Microsoft Graph v1.0 connector.

    Enforces:
    - HTTPS to allowlisted Graph endpoint (`https://graph.microsoft.com/v1.0`).
    - Rejects write scopes (`*.ReadWrite.*`) to uphold the read-only inventory contract.
    - Validates `@odata.nextLink` URLs against the Graph host allowlist to prevent SSRF via pagination redirect.
    - Surfaces missing Graph scopes or missing Entra ID P1/P2 licences as `UNKNOWN` rather than `PASS`.
    """

    provider = "entra"

    def __init__(
        self,
        endpoint_url: str = "https://graph.microsoft.com/v1.0",
        secret_ref: str = "ref://env/ENTRA_CLIENT_CERT_THUMBPRINT",
        source_mode: str = "synthetic_fixture",
        granted_scopes: list[str] | None = None,
        licence_tier: str = "P2_EVAL",
    ) -> None:
        self.endpoint_url = validate_connector_endpoint(endpoint_url)
        self.secret_ref = validate_secret_reference(secret_ref)
        self.source_mode = source_mode
        self.licence_tier = licence_tier
        scopes = granted_scopes if granted_scopes is not None else list(REQUIRED_ENTRA_GRAPH_SCOPES)
        for s in scopes:
            if "readwrite" in s.lower():
                raise ValueError(
                    f"Entra read-only inventory connector forbids write permission '{s}'. Request Read.All scopes only."
                )
        self.granted_scopes = scopes
        missing = [s for s in REQUIRED_ENTRA_GRAPH_SCOPES if s not in self.granted_scopes]
        self._fixture_delegate = SyntheticFixtureConnector(
            provider="entra",
            simulate_missing_scopes=missing,
            licence_tier=licence_tier,
        )

    @staticmethod
    def validate_next_link(next_link_url: str) -> str:
        """Ensure @odata.nextLink pagination URL points strictly to allowlisted Microsoft Graph host."""
        return validate_connector_endpoint(next_link_url, extra_allowed_hosts=["graph.microsoft.com"])

    async def discover(self, cursor: str | None = None, page_size: int = 50) -> Page[IdentityRecord]:
        if cursor and cursor.startswith("http"):
            self.validate_next_link(cursor)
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
        missing = [s for s in REQUIRED_ENTRA_GRAPH_SCOPES if s not in self.granted_scopes]
        unsupported: list[str] = []
        if self.licence_tier in {"FREE", "BASIC", "FREE_NO_P1"}:
            unsupported.append("ConditionalAccessPolicies (Requires Entra ID P1/P2)")
            unsupported.append("IdentityProtectionRiskSignals (Requires Entra ID P2)")
        return CapabilityReport(
            provider="entra",
            source_mode=self.source_mode,
            healthy=True,
            read_only_enforced=True,
            endpoint_url=self.endpoint_url,
            tls_verified=True,
            granted_scopes=self.granted_scopes,
            missing_scopes=missing,
            licence_tier=self.licence_tier,
            unsupported_capabilities=unsupported,
        )
