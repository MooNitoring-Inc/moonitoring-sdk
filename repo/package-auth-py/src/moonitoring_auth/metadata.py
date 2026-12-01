"""Discovery: the issuer's metadata (OpenID Connect Discovery 1.0, RFC 8414)."""

from __future__ import annotations

import dataclasses
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .environment import Issuer, is_loopback
from .errors import DiscoveryError

OPENID_CONFIGURATION = "/.well-known/openid-configuration"
OAUTH_AUTHORIZATION_SERVER = "/.well-known/oauth-authorization-server"


def well_known(issuer: Issuer, suffix: str, *, insert: bool) -> str:
    """The address of a well-known document: appended to the path (OpenID), or inserted before it (RFC 8414)."""
    parts = urlsplit(issuer.value)
    path = parts.path.rstrip("/")
    joined = f"{suffix}{path}" if insert else f"{path}{suffix}"
    return urlunsplit((parts.scheme, parts.netloc, joined, "", ""))


def openid_document_url(issuer: Issuer) -> str:
    """Where the OpenID Connect discovery document is."""
    return well_known(issuer, OPENID_CONFIGURATION, insert=False)


def oauth_document_url(issuer: Issuer) -> str:
    """Where the OAuth 2.0 metadata (RFC 8414) is."""
    return well_known(issuer, OAUTH_AUTHORIZATION_SERVER, insert=True)


@dataclasses.dataclass(frozen=True)
class ProviderMetadata:
    """The issuer's metadata, with what this client uses."""

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    revocation_endpoint: str | None = None
    userinfo_endpoint: str | None = None
    jwks_uri: str | None = None
    end_session_endpoint: str | None = None
    code_challenge_methods_supported: tuple[str, ...] = ()
    token_endpoint_auth_methods_supported: tuple[str, ...] = ()
    id_token_signing_alg_values_supported: tuple[str, ...] = ()
    authorization_response_iss_parameter_supported: bool = False

    @classmethod
    def from_document(cls, document: Any, issuer: Issuer) -> ProviderMetadata:
        """Reads and checks a document: it must name ``issuer``, support PKCE ``S256`` and name only https
        endpoints (or loopback ones for a loopback issuer)."""
        if not isinstance(document, dict):
            raise DiscoveryError("the document is not a JSON object")

        def text(name: str, required: bool = False) -> str | None:
            value = document.get(name)
            if value is None and not required:
                return None
            if not isinstance(value, str) or not value:
                raise DiscoveryError(f"the document has no usable {name}")
            return value

        def strings(name: str) -> tuple[str, ...]:
            value = document.get(name) or []
            if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
                raise DiscoveryError(f"the document's {name} is not a list of strings")
            return tuple(value)

        metadata = cls(
            issuer=text("issuer", True) or "",
            authorization_endpoint=text("authorization_endpoint", True) or "",
            token_endpoint=text("token_endpoint", True) or "",
            revocation_endpoint=text("revocation_endpoint"),
            userinfo_endpoint=text("userinfo_endpoint"),
            jwks_uri=text("jwks_uri"),
            end_session_endpoint=text("end_session_endpoint"),
            code_challenge_methods_supported=strings("code_challenge_methods_supported"),
            token_endpoint_auth_methods_supported=strings("token_endpoint_auth_methods_supported"),
            id_token_signing_alg_values_supported=strings("id_token_signing_alg_values_supported"),
            authorization_response_iss_parameter_supported=document.get(
                "authorization_response_iss_parameter_supported"
            )
            is True,
        )
        if metadata.issuer != issuer.value:
            raise DiscoveryError("the document names another issuer")
        methods = metadata.code_challenge_methods_supported
        if methods and "S256" not in methods:
            raise DiscoveryError("the issuer does not support PKCE S256")
        for endpoint in (
            metadata.authorization_endpoint,
            metadata.token_endpoint,
            metadata.revocation_endpoint,
            metadata.userinfo_endpoint,
            metadata.jwks_uri,
            metadata.end_session_endpoint,
        ):
            if endpoint is None:
                continue
            scheme = urlsplit(endpoint).scheme
            if not (scheme == "https" or (scheme == "http" and issuer.is_loopback and is_loopback(endpoint))):
                raise DiscoveryError("the document names an endpoint that is not https")
        return metadata

    @property
    def prefers_basic_auth(self) -> bool:
        """Whether a confidential client sends its secret with HTTP Basic (RFC 8414's default)."""
        methods = self.token_endpoint_auth_methods_supported
        return not methods or "client_secret_basic" in methods or "client_secret_post" not in methods
