"""Base connector protocol, SSRF/allowlist validation, and secret-reference enforcement."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime
from urllib.parse import urlparse

from packages.contracts import (
    AssignmentRecord,
    CapabilityReport,
    EntitlementRecord,
    IdentityRecord,
    NormalizedEvent,
    Page,
)

ALLOWED_CONNECTOR_SCHEMES = {"ldaps", "https", "fixture"}

DEFAULT_ALLOWED_CONNECTOR_HOSTS = {
    "dc01.identitysentinel.test",
    "graph.microsoft.com",
    "login.microsoftonline.com",
    "sts.amazonaws.com",
    "iam.amazonaws.com",
    "cloudtrail.amazonaws.com",
    "wazuh.identitysentinel.test",
    "zeek.identitysentinel.test",
    "splunk.identitysentinel.test",
    "synthetic.local",
}


def validate_secret_reference(secret_ref: str) -> str:
    """Ensure only indirect secret references (`ref://env/...` or `ref://vault/...`) are accepted."""
    cleaned = secret_ref.strip()
    if not (cleaned.startswith("ref://env/") or cleaned.startswith("ref://vault/")):
        raise ValueError(
            "Raw secrets are forbidden. Use an indirect secret reference URI starting with "
            "'ref://env/' or 'ref://vault/'."
        )
    return cleaned


def validate_connector_endpoint(
    endpoint_url: str,
    extra_allowed_hosts: list[str] | None = None,
) -> str:
    """Prevent SSRF and insecure transport by enforcing scheme and destination host allowlists."""
    parsed = urlparse(endpoint_url.strip())
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()

    if scheme not in ALLOWED_CONNECTOR_SCHEMES:
        raise ValueError(
            f"Disallowed connector transport scheme '{scheme}'. Only {sorted(ALLOWED_CONNECTOR_SCHEMES)} are permitted (plain LDAP/HTTP forbidden)."
        )

    allowed_hosts = set(DEFAULT_ALLOWED_CONNECTOR_HOSTS)
    if extra_allowed_hosts:
        allowed_hosts.update(h.lower().strip() for h in extra_allowed_hosts if h.strip())

    if host not in allowed_hosts:
        raise ValueError(
            f"SSRF protection blocked outbound connection to non-allowlisted host '{host}'."
        )

    return endpoint_url.strip()


class ReadOnlyConnector(ABC):
    """Standard read-only contract across AD, Entra ID, AWS IAM, Wazuh, Zeek, and Fixtures."""

    provider: str
    source_mode: str

    @abstractmethod
    async def discover(self, cursor: str | None = None, page_size: int = 50) -> Page[IdentityRecord]:
        """Discover paginated identities."""

    @abstractmethod
    async def entitlements(
        self, cursor: str | None = None, page_size: int = 50
    ) -> tuple[Page[EntitlementRecord], list[AssignmentRecord]]:
        """Discover paginated entitlements and assignments."""

    @abstractmethod
    async def events(
        self, since: datetime | None = None, cursor: str | None = None, page_size: int = 100
    ) -> Page[NormalizedEvent]:
        """Discover normalized authentication, privilege, or sensor events."""

    @abstractmethod
    async def health(self) -> CapabilityReport:
        """Report connector readiness, granted permissions, and licence limitations."""
