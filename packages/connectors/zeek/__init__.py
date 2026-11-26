"""Read-only Zeek NDR network telemetry lab & fixture connector (Module 10)."""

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


class ZeekNdrReadOnlyConnector(ReadOnlyConnector):
    """Read-only Zeek NDR connector surfacing Kerberos RC4 downgrade and cleartext LDAP bind notices."""

    provider = "zeek"

    def __init__(
        self,
        endpoint_url: str = "https://zeek.identitysentinel.test:9443",
        secret_ref: str = "ref://env/ZEEK_LOG_STREAM_TOKEN",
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
            provider="zeek",
            source_type="zeek_kerberos_notice",
            source_mode=self.source_mode,
            provider_event_id="zeek-krb-rc4-4410",
            actor_id="svc.backup.exec@identitysentinel.test",
            actor_display="Legacy Backup Service Account",
            target_id="DC01$@identitysentinel.test",
            target_display="DC01 KDC Service",
            action="kerberos_weak_encryption_tgs_req",
            outcome="success",
            ip_address="10.77.0.45",
            device_id="10.77.0.45",
            auth_protocol="Kerberos_RC4_HMAC",
            observed_at=base - timedelta(minutes=16),
            redacted_payload={"cipher": "rc4-hmac", "request_type": "TGS", "service": "cifs/DC01.identitysentinel.test"},
        )
        return Page[NormalizedEvent](
            items=[ev],
            next_cursor=None,
            source_provider=self.provider,
            source_mode=self.source_mode,
        )

    async def health(self) -> CapabilityReport:
        return CapabilityReport(
            provider="zeek",
            source_mode=self.source_mode,
            healthy=True,
            read_only_enforced=True,
            endpoint_url=self.endpoint_url,
            tls_verified=True,
            granted_scopes=["zeek:kerberos_log:read", "zeek:notice_log:read"],
            licence_tier="OPEN_SOURCE_LAB",
        )
