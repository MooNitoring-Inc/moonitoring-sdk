"""What the sync and async clients share: the requests they send and how they read the answers, without I/O."""

from __future__ import annotations

import base64
import dataclasses
import json
from typing import Any
from urllib.parse import quote_plus

import httpx

from .authorization import (
    AuthorizationOptions,
    AuthorizationRequest,
    CallbackParams,
    PendingAuthorization,
    build_request,
    check_callback,
    printable,
)
from .config import ClientConfig
from .errors import (
    ConfigurationError,
    IdTokenError,
    IdTokenReason,
    InvalidResponseError,
    OAuthError,
    StatusError,
    UnreachableError,
)
from .id_token import Expected, JwksCache
from .metadata import ProviderMetadata
from .secret import Secret
from .tokens import Tokens

#: The largest answer read from the issuer.
MAX_BODY_BYTES = 256 * 1024
USER_AGENT = "moonitoring-auth-python/0.1.0"
_REFRESH_RESERVED = frozenset({"grant_type", "refresh_token", "client_id", "client_secret"})


@dataclasses.dataclass(frozen=True, repr=False)
class Request:
    """One call to the issuer. Never shown by ``repr``: it may carry secrets."""

    endpoint: str
    method: str
    url: str
    headers: dict[str, str]
    form: dict[str, str] | None = None

    def __repr__(self) -> str:
        return f"Request({self.endpoint!r})"


def base_headers(config: ClientConfig) -> dict[str, str]:
    headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
    for name, value in config.headers:
        headers[name] = value.expose()
    return headers


def read_json(endpoint: str, response: httpx.Response) -> Any:
    """The JSON of a 2xx answer, or the error it means."""
    body = response.content
    if len(body) > MAX_BODY_BYTES:
        raise InvalidResponseError(endpoint, "the answer is larger than allowed")
    if not 200 <= response.status_code < 300:
        raise error_of(endpoint, response.status_code, body)
    try:
        return json.loads(body)
    except ValueError as error:
        raise InvalidResponseError(endpoint, "the answer is not JSON") from error


def error_of(endpoint: str, status: int, body: bytes) -> Exception:
    try:
        document = json.loads(body)
    except ValueError:
        document = None
    error = document.get("error") if isinstance(document, dict) else None
    if isinstance(error, str) and 0 < len(error) <= 128 and error.isprintable() and '"' not in error:
        description = document.get("error_description") if isinstance(document, dict) else None
        return OAuthError(error, printable(description) if isinstance(description, str) else None)
    return StatusError(endpoint, status)


def unreachable(endpoint: str, error: httpx.HTTPError) -> UnreachableError:
    return UnreachableError(endpoint, type(error).__name__)


class Core:
    """A client of one issuer once discovery is done: builds every request and reads every answer."""

    def __init__(self, config: ClientConfig, metadata: ProviderMetadata) -> None:
        self.config = config
        self.metadata = metadata
        self.keys = JwksCache()

    def authorization_request(self, options: AuthorizationOptions) -> AuthorizationRequest:
        redirect_uri = options.redirect_uri or self.config.redirect_uri
        if redirect_uri is None:
            raise ConfigurationError("no redirect URI is configured")
        scopes = options.scopes if options.scopes is not None else self.config.scopes
        return build_request(self.metadata, self.config.client_id, redirect_uri, scopes, options)

    def code_exchange(self, pending: PendingAuthorization, callback: CallbackParams) -> Request:
        code = check_callback(pending, callback, self.metadata)
        return self.token_request(
            {
                "grant_type": "authorization_code",
                "code": code.expose(),
                "redirect_uri": pending.redirect_uri,
                "code_verifier": pending.verifier.expose(),
            }
        )

    def refresh(self, refresh_token: Secret, params: dict[str, str] | None) -> Request:
        params = params or {}
        if _REFRESH_RESERVED & params.keys():
            raise ConfigurationError("a refresh parameter is set by the client itself")
        return self.token_request({"grant_type": "refresh_token", "refresh_token": refresh_token.expose(), **params})

    def token_request(self, form: dict[str, str]) -> Request:
        headers = base_headers(self.config)
        self._authenticate(form, headers)
        return Request("token", "POST", self.metadata.token_endpoint, headers, form)

    def revocation(self, token: Secret, hint: str) -> Request:
        if self.metadata.revocation_endpoint is None:
            raise ConfigurationError("the issuer has no revocation endpoint")
        form = {"token": token.expose(), "token_type_hint": hint}
        headers = base_headers(self.config)
        self._authenticate(form, headers)
        return Request("revocation", "POST", self.metadata.revocation_endpoint, headers, form)

    def userinfo(self, access_token: Secret) -> Request:
        if self.metadata.userinfo_endpoint is None:
            raise ConfigurationError("the issuer has no userinfo endpoint")
        headers = {**base_headers(self.config), "Authorization": f"Bearer {access_token.expose()}"}
        return Request("userinfo", "GET", self.metadata.userinfo_endpoint, headers)

    def jwks(self) -> Request:
        if self.metadata.jwks_uri is None:
            raise IdTokenError(IdTokenReason.UNKNOWN_KEY)
        return Request("jwks", "GET", self.metadata.jwks_uri, base_headers(self.config))

    def expected(self, nonce: Secret | None) -> Expected:
        return Expected(
            issuer=self.metadata.issuer,
            client_id=self.config.client_id,
            nonce=nonce,
            algorithms=self.metadata.id_token_signing_alg_values_supported,
            clock_skew=self.config.clock_skew,
        )

    @staticmethod
    def tokens(response: httpx.Response) -> Tokens:
        return Tokens.from_response(read_json("token", response))

    def _authenticate(self, form: dict[str, str], headers: dict[str, str]) -> None:
        secret = self.config.client_secret
        if secret is None:
            form["client_id"] = self.config.client_id
        elif self.metadata.prefers_basic_auth:
            # RFC 6749, section 2.3.1: each part is form-encoded before it is joined.
            pair = f"{quote_plus(self.config.client_id)}:{quote_plus(secret.expose())}"
            headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode("ascii")
        else:
            form["client_id"] = self.config.client_id
            form["client_secret"] = secret.expose()
