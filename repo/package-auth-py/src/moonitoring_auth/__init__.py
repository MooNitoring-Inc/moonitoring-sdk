"""**Sign in with MooNitoring**: an OAuth 2.1 and OpenID Connect client.

Discovery, PKCE ``S256`` with ``state`` and ``nonce``, the callback checks (``state`` in constant time, ``iss`` as RFC
9207 asks), the code exchange, refresh, revocation, ID token verification against the issuer's JWKS, ``userinfo``, the
native loopback flow and sealed cookies for a web app's server; the active Organization, Log in as and typed
refusals. Production is the default issuer; stage is chosen with ``Environment.STAGE``.
"""

from .async_client import AsyncClient
from .authorization import AuthorizationOptions, AuthorizationRequest, CallbackParams, PendingAuthorization
from .client import Client
from .config import ClientConfig, HeaderSource
from .environment import Environment, Issuer
from .errors import (
    AccessDeniedError,
    AccessTokenError,
    ActAsError,
    ActAsReason,
    BrowserError,
    CallbackError,
    CallbackReason,
    ConfigurationError,
    DiscoveryError,
    IdTokenError,
    IdTokenReason,
    InvalidResponseError,
    KeysUnavailableError,
    ListenerError,
    MoonitoringAuthError,
    OAuthError,
    OAuthErrorKind,
    StatusError,
    TimedOutError,
    TooManyRequestsError,
    UnreachableError,
)
from .metadata import ProviderMetadata
from .native import LoopbackListener, sign_in_with_browser
from .secret import Secret
from .tokens import ActAs, IdTokenClaims, RotatedRefreshToken, Tokens, UserInfo
from .web import CookieSealer, WebSession, safe_return_to

__all__ = [
    "AccessDeniedError",
    "AccessTokenError",
    "ActAs",
    "ActAsError",
    "ActAsReason",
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
    "HeaderSource",
    "IdTokenClaims",
    "IdTokenError",
    "IdTokenReason",
    "InvalidResponseError",
    "Issuer",
    "KeysUnavailableError",
    "ListenerError",
    "LoopbackListener",
    "MoonitoringAuthError",
    "OAuthError",
    "OAuthErrorKind",
    "PendingAuthorization",
    "ProviderMetadata",
    "RotatedRefreshToken",
    "Secret",
    "StatusError",
    "TimedOutError",
    "Tokens",
    "TooManyRequestsError",
    "UnreachableError",
    "UserInfo",
    "WebSession",
    "safe_return_to",
    "sign_in_with_browser",
]
