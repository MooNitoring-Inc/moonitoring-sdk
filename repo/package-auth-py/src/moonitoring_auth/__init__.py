"""**Sign in with MooNitoring**: an OAuth 2.1 and OpenID Connect client.

Discovery, PKCE ``S256`` with ``state`` and ``nonce``, the callback checks (``state`` in constant time, ``iss`` as RFC
9207 asks), the code exchange, refresh, revocation, ID token verification against the issuer's JWKS, ``userinfo``, the
native loopback flow and sealed cookies for a web app's server. Production is the default issuer; stage is chosen
with ``Environment.STAGE``.
"""

from .async_client import AsyncClient
from .authorization import AuthorizationOptions, AuthorizationRequest, CallbackParams, PendingAuthorization
from .client import Client
from .config import ClientConfig
from .environment import Environment, Issuer
from .errors import (
    AccessDeniedError,
    BrowserError,
    CallbackError,
    CallbackReason,
    ConfigurationError,
    DiscoveryError,
    IdTokenError,
    IdTokenReason,
    InvalidResponseError,
    ListenerError,
    MoonitoringAuthError,
    OAuthError,
    StatusError,
    TimedOutError,
    UnreachableError,
)
from .metadata import ProviderMetadata
from .native import LoopbackListener, sign_in_with_browser
from .secret import Secret
from .tokens import IdTokenClaims, Tokens, UserInfo
from .web import CookieSealer, WebSession, safe_return_to

__all__ = [
    "AccessDeniedError",
    "AsyncClient",
    "AuthorizationOptions",
    "AuthorizationRequest",
    "BrowserError",
    "CallbackError",
    "CallbackParams",
    "CallbackReason",
    "Client",
    "ClientConfig",
    "ConfigurationError",
    "CookieSealer",
    "DiscoveryError",
    "Environment",
    "IdTokenClaims",
    "IdTokenError",
    "IdTokenReason",
    "InvalidResponseError",
    "Issuer",
    "ListenerError",
    "LoopbackListener",
    "MoonitoringAuthError",
    "OAuthError",
    "PendingAuthorization",
    "ProviderMetadata",
    "Secret",
    "StatusError",
    "TimedOutError",
    "Tokens",
    "UnreachableError",
    "UserInfo",
    "WebSession",
    "safe_return_to",
    "sign_in_with_browser",
]
