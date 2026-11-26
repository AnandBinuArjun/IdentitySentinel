"""Read-only Wazuh EDR lab & fixture connector (Module 10)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from packages.connectors.base import (
    ReadOnlyConnector,
    validate_connector_endpoint,
    validate_secret_reference,
)
from packages.contracts import (
    AssignmentRecord,
    CapabilityReport,
    EntitlementRecord,
    IdentityRecord,
    NormalizedEvent,
    Page,
)


class WazuhEdrReadOnlyConnector(ReadOnlyConnector):
    """Read-only Wazuh EDR connector producing endpoint credential & privilege alert telemetry."""

    provider = "wazuh"

    def __init__(
        self,
        endpoint_url: str = "https://wazuh.identitysentinel.test:55000",
        secret_ref: str = "ref://env/WAZUH_API_READONLY_TOKEN",
        source_mode: str = "synthetic_fixture",
    ) -> None:
        self.endpoint_url = validate_connector_endpoint(endpoint_url)
        self.secret_ref = validate_secret_reference(secret_ref)
        self.source_mode = source_mode

    async def discover(self, cursor: str | None = None, page_size: int = 50) -> Page[IdentityRecord]:
        return Page[IdentityRecord](items=[], source_provider=self.provider, source_mode=self.source_mode)

    async def entitlements(
        self, cursor: str | None = None, page_size: int = 50
    ) -> tuple[Page[EntitlementRecord], list[AssignmentRecord]]:
        return (
            Page[EntitlementRecord](items=[], source_provider=self.provider, source_mode=self.source_mode),
            [],
        )

    async def events(
        self, since: datetime | None = None, cursor: str | None = None, page_size: int = 100
    ) -> Page[NormalizedEvent]:
        base = datetime(2026, 11, 26, 12, 0, 0, tzinfo=timezone.utc)
        ev = NormalizedEvent(
            provider="wazuh",
            source_type="wazuh_edr_alert",
            source_mode=self.source_mode,
            provider_event_id="wazuh-al-88412",
            actor_id="svc.backup.exec@identitysentinel.test",
            actor_display="Legacy Backup Service Account",
            target_id="WS01.identitysentinel.test",
            target_display="WS01 Workstation Host",
            action="suspicious_service_principal_lateral_logon",
            outcome="success",
            ip_address="10.77.0.45",
            device_id="WS01.identitysentinel.test",
            auth_protocol="Kerberos_RC4",
            observed_at=base - timedelta(minutes=15),
            redacted_payload={"wazuhRuleId": "60122", "ruleLevel": 12, "agentName": "WS01"},
        )
        return Page[NormalizedEvent](
            items=[ev],
            next_cursor=None,
            source_provider=self.provider,
            source_mode=self.source_mode,
        )

    async def health(self) -> CapabilityReport:
        return CapabilityReport(
            provider="wazuh",
            source_mode=self.source_mode,
            healthy=True,
            read_only_enforced=True,
            endpoint_url=self.endpoint_url,
            tls_verified=True,
            granted_scopes=["wazuh:agents:read", "wazuh:alerts:read"],
            licence_tier="OPEN_SOURCE_LAB",
        )
