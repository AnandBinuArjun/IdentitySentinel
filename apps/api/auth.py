"""OIDC JWT verification, server-side RBAC, and tenant context binding."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import Any

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from apps.api.config import Settings, get_settings
from apps.api.database import set_current_tenant_id

VALID_ROLES = {
    "security_analyst",
    "identity_engineer",
    "access_owner",
    "auditor",
    "administrator",
}

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "security_analyst": {
        "inventory:read",
        "graph:read",
        "findings:read",
        "events:read",
        "incidents:read",
        "incidents:write",
        "policies:evaluate",
        "remediations:propose",
        "remediations:read",
        "reports:read",
        "audit:read",
    },
    "identity_engineer": {
        "connectors:read",
        "connectors:sync",
        "inventory:read",
        "graph:read",
        "findings:read",
        "events:read",
        "incidents:read",
        "access_requests:create",
        "access_requests:read",
        "reviews:read",
        "lifecycle:simulate",
        "policies:evaluate",
        "policies:write",
        "remediations:propose",
        "remediations:read",
        "reports:read",
    },
    "access_owner": {
        "inventory:read",
        "graph:read",
        "findings:read",
        "access_requests:read",
        "access_requests:decide",
        "reviews:create",
        "reviews:read",
        "reviews:decide",
        "remediations:read",
        "remediations:approve",
        "reports:read",
    },
    "auditor": {
        "connectors:read",
        "inventory:read",
        "graph:read",
        "findings:read",
        "events:read",
        "incidents:read",
        "access_requests:read",
        "reviews:read",
        "policies:evaluate",
        "remediations:read",
        "reports:read",
        "audit:read",
    },
    "administrator": {
        "connectors:read",
        "connectors:write",
        "connectors:sync",
        "inventory:read",
        "graph:read",
        "findings:read",
        "events:read",
        "incidents:read",
        "incidents:write",
        "access_requests:create",
        "access_requests:read",
        "reviews:create",
        "reviews:read",
        "lifecycle:simulate",
        "policies:evaluate",
        "policies:write",
        "remediations:propose",
        "remediations:read",
        "remediations:execute",
        "reports:read",
        "audit:read",
        "settings:write",
        "access_requests:decide",
        "remediations:approve",
    },
}

bearer_scheme = HTTPBearer(auto_error=False)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    rem = len(segment) % 4
    if rem:
        segment += "=" * (4 - rem)
    return base64.urlsafe_b64decode(segment.encode("ascii"))


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    user_id: str
    tenant_id: str
    email: str
    display_name: str
    roles: tuple[str, ...]
    token_issuer: str

    @property
    def primary_role(self) -> str:
        return self.roles[0] if self.roles else "auditor"

    def has_permission(self, permission: str) -> bool:
        for role in self.roles:
            if permission in ROLE_PERMISSIONS.get(role, set()):
                return True
        return False


_JWKS_KEY_STORE: dict[str, str] = {}


def register_jwks_key(kid: str, key: str) -> None:
    """Register a verification key by `kid` for OIDC JWKS signature validation and rotation testing."""
    _JWKS_KEY_STORE[kid] = key


def clear_jwks_keys() -> None:
    _JWKS_KEY_STORE.clear()


def issue_local_oidc_token(
    *,
    user_id: str,
    tenant_id: str,
    roles: list[str],
    email: str = "analyst@identitysentinel.test",
    display_name: str = "Lab Security Operator",
    expires_in_seconds: int = 3600,
    issuer: str | None = None,
    audience: str | None = None,
    kid: str = "dev-key-1",
    signing_key: str | None = None,
    algorithm: str = "HS256",
) -> str:
    """Issue a RFC 7519 signed OIDC JWT for local development and automated test suites."""
    settings = get_settings()
    now = int(time.time())
    header = {"alg": algorithm, "typ": "JWT", "kid": kid}
    payload = {
        "sub": user_id,
        "tenant_id": tenant_id,
        "email": email,
        "name": display_name,
        "roles": roles,
        "iss": issuer or settings.oidc_issuer,
        "aud": audience or settings.oidc_audience,
        "iat": now,
        "nbf": now - 5,
        "exp": now + expires_in_seconds,
    }
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")

    key = (signing_key or settings.oidc_dev_secret).encode("utf-8")
    digest_mod = hashlib.sha384 if algorithm == "HS384" else hashlib.sha256
    sig = hmac.new(key, signing_input, digest_mod).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


def verify_oidc_token(token: str, settings: Settings | None = None) -> AuthenticatedPrincipal:
    """Validate OIDC JWT signature, issuer, audience, expiry, nbf, tenant_id, and roles."""
    cfg = settings or get_settings()
    allowed_algs = {a.strip() for a in cfg.oidc_algorithms.split(",") if a.strip()}

    parts = token.split(".")
    if len(parts) != 3:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed OIDC JWT structure.",
        )

    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        claims = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        provided_sig = _b64url_decode(sig_b64)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed OIDC token encoding.",
        ) from exc

    alg = str(header.get("alg", ""))
    if alg not in allowed_algs or alg.lower() == "none":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Unsupported or insecure JWT algorithm: {alg}",
        )

    kid = header.get("kid")
    if kid and kid in _JWKS_KEY_STORE:
        verification_key = _JWKS_KEY_STORE[kid]
    elif _JWKS_KEY_STORE and kid not in _JWKS_KEY_STORE:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Unknown JWKS key ID (kid): {kid}",
        )
    else:
        verification_key = cfg.oidc_dev_secret

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    digest_mod = hashlib.sha384 if alg == "HS384" else hashlib.sha256
    expected_sig = hmac.new(verification_key.encode("utf-8"), signing_input, digest_mod).digest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="OIDC token cryptographic signature verification failed.",
        )

    now = int(time.time())
    exp = claims.get("exp")
    if not isinstance(exp, (int, float)) or now >= int(exp):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="OIDC token has expired.",
        )

    nbf = claims.get("nbf")
    if isinstance(nbf, (int, float)) and now < int(nbf):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="OIDC token is not yet valid (nbf).",
        )

    if claims.get("iss") != cfg.oidc_issuer:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="OIDC token issuer (iss) mismatch.",
        )

    aud = claims.get("aud")
    aud_list = aud if isinstance(aud, list) else [aud]
    if cfg.oidc_audience not in aud_list:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="OIDC token audience (aud) mismatch.",
        )

    user_id = str(claims.get("sub") or "").strip()
    tenant_id = str(claims.get("tenant_id") or "").strip()
    raw_roles = claims.get("roles") or []
    if not user_id or not tenant_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="OIDC token missing required 'sub' or 'tenant_id' claim.",
        )

    if not isinstance(raw_roles, list) or not raw_roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="OIDC token has no assigned roles.",
        )

    valid_assigned = tuple(r for r in raw_roles if r in VALID_ROLES)
    if not valid_assigned:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="No recognized IdentitySentinel RBAC role in token.",
        )

    return AuthenticatedPrincipal(
        user_id=user_id,
        tenant_id=tenant_id,
        email=str(claims.get("email", "user@identitysentinel.test")),
        display_name=str(claims.get("name", user_id)),
        roles=valid_assigned,
        token_issuer=str(claims.get("iss")),
    )


async def get_current_principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    settings: Settings = Depends(get_settings),
) -> AuthenticatedPrincipal:
    """FastAPI dependency extracting and validating the OIDC principal and setting tenant RLS context."""
    token: str | None = None
    if credentials and credentials.scheme.lower() == "bearer":
        token = credentials.credentials
    elif "sentinel_session" in request.cookies:
        token = request.cookies["sentinel_session"]

    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required: missing Bearer token or HTTP-only session cookie.",
        )

    principal = verify_oidc_token(token, settings)
    set_current_tenant_id(principal.tenant_id)
    request.state.principal = principal
    return principal


def require_permission(permission: str) -> Any:
    """Server-side RBAC dependency factory."""

    async def _dependency(
        principal: AuthenticatedPrincipal = Depends(get_current_principal),
    ) -> AuthenticatedPrincipal:
        if not principal.has_permission(permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"RBAC denial: roles {list(principal.roles)} lack permission '{permission}'.",
            )
        return principal

    return _dependency
