"""What the sync and async clients share: the requests they send and how they read the answers, without I/O."""

from __future__ import annotations

import base64
import dataclasses
import json
from collections.abc import Mapping
from typing import Any
from urllib.parse import quote_plus

import httpx

from ._checks import looks_like_uuid, refuse_reserved_header
from .act_as import announced_session, check_act_as_endpoint
from .authorization import (
    AuthorizationOptions,
    AuthorizationRequest,
    CallbackParams,
    PendingAuthorization,
    build_act_as_request,
    build_request,
    check_callback,
)
from .config import ClientConfig
from .errors import (
    ActAsError,
    ActAsReason,
    ConfigurationError,
    DiscoveryError,
    IdTokenError,
    IdTokenReason,
    InvalidResponseError,
    OAuthError,
    StatusError,
    UnreachableError,
)
from .id_token import Expected
from .keys import CACHED_FETCH_TIMEOUT, JwksCache
from .metadata import ProviderMetadata
from .refusals import refusal_of
from .secret import Secret
from .tokens import Tokens

#: The largest answer read from the issuer.
MAX_BODY_BYTES = 256 * 1024
USER_AGENT = "moonitoring-auth-python/0.2.0"
#: Every way a fetch of the keys fails: each is a key fetch that failed, never a refusal of the client.
KEY_FETCH_FAILURES = (UnreachableError, StatusError, OAuthError, InvalidResponseError)
_REFRESH_RESERVED = frozenset({"grant_type", "refresh_token", "client_id", "client_secret"})


@dataclasses.dataclass(frozen=True, repr=False)
class Request:
    """One call to the issuer. Never shown by ``repr``: it may carry secrets."""

    endpoint: str
    method: str
    url: str
    headers: dict[str, str]
    form: dict[str, str] | None = None
    timeout: float | None = None

    def __repr__(self) -> str:
        return f"Request({self.endpoint!r})"


def base_headers(config: ClientConfig) -> dict[str, str]:
    headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
    for name, value in config.headers:
        headers[name] = value.expose()
    return headers


def check_config(config: ClientConfig) -> None:
    """Refuses, before anything is sent, a fixed header the client sets itself and an unsafe ``act_as_endpoint``."""
    for name, _ in config.headers:
        refuse_reserved_header(name)
    check_act_as_endpoint(config)
    for name, seconds in (("keys_max_age", config.keys_max_age), ("keys_max_stale", config.keys_max_stale)):
        if not 0 <= seconds < float("inf"):
            raise ConfigurationError(f"{name} must be a number of seconds, zero or more")


def given_metadata(config: ClientConfig, document: object) -> ProviderMetadata:
    """The issuer's metadata given by the application: checked like a discovered document, and it must announce the
    ``iss`` of RFC 9207, since nothing proves it is the issuer's own."""
    given = dict(document) if isinstance(document, Mapping) else document
    metadata = ProviderMetadata.from_document(given, config.resolved_issuer)
    if not metadata.authorization_response_iss_parameter_supported:
        raise DiscoveryError("the given metadata does not announce authorization_response_iss_parameter_supported")
    return metadata


def with_source(headers: dict[str, str], extra: object) -> httpx.Headers:
    """The headers of a call: the static ones, then those of the header source, which win over a static one of the
    same name. A header the client sets itself is refused, and the call is not sent."""
    if not isinstance(extra, Mapping):
        raise ConfigurationError("the header source did not return a mapping of headers")
    merged = httpx.Headers(headers)
    for name, value in extra.items():
        if not isinstance(name, str) or not isinstance(value, str):
            raise ConfigurationError("the header source returned a header that is not text")
        refuse_reserved_header(name)
        merged[name] = value
    return merged


def read_json(endpoint: str, response: httpx.Response) -> Any:
    """The JSON of a 2xx answer, or the error it means."""
    body = response.content
    if len(body) > MAX_BODY_BYTES:
        raise InvalidResponseError(endpoint, "the answer is larger than allowed")
    if not 200 <= response.status_code < 300:
        raise refusal_of(endpoint, response.status_code, body, response.headers.get("retry-after"))
    try:
        return json.loads(body)
    except ValueError as error:
        raise InvalidResponseError(endpoint, "the answer is not JSON") from error


def unreachable(endpoint: str, error: httpx.HTTPError) -> UnreachableError:
    return UnreachableError(endpoint, type(error).__name__)


class Core:
    """A client of one issuer once discovery is done: builds every request and reads every answer."""

    def __init__(self, config: ClientConfig, metadata: ProviderMetadata) -> None:
        check_config(config)
        self.config = config
        self.metadata = metadata
        self.keys = JwksCache(config.keys_max_age, config.keys_max_stale)

    def authorization_request(self, options: AuthorizationOptions) -> AuthorizationRequest:
        session = options.act_as_session
        if session is not None and not looks_like_uuid(session):
            raise ActAsError(ActAsReason.INVALID_SESSION)
        redirect_uri = options.redirect_uri or self.config.redirect_uri
        if redirect_uri is None:
            raise ConfigurationError("no redirect URI is configured")
        if session is not None:
            if self.config.act_as_endpoint is None:
                raise ConfigurationError("no act-as endpoint is configured")
            return build_act_as_request(self.config.act_as_endpoint, self.config.client_id, redirect_uri, session)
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

    def switch_organization(self, refresh_token: Secret, organization_id: str) -> Request:
        if not looks_like_uuid(organization_id):
            raise ConfigurationError("the Organization id is not a UUID")
        return self.refresh(refresh_token, {"organization_id": organization_id})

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
        """The fetch of the keys; while keys are cached it waits at most :data:`CACHED_FETCH_TIMEOUT` seconds, so an
        outage costs little."""
        if self.metadata.jwks_uri is None:
            raise IdTokenError(IdTokenReason.UNKNOWN_KEY)
        timeout = min(CACHED_FETCH_TIMEOUT, self.config.timeout) if self.keys.has_keys else None
        return Request("jwks", "GET", self.metadata.jwks_uri, base_headers(self.config), timeout=timeout)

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

    @staticmethod
    def act_as_session(pending: PendingAuthorization, tokens: Tokens) -> str | None:
        """The Log in as session whose access token is still to verify, once the answer is checked against
        ``pending``; ``None`` for a person's sign-in."""
        return announced_session(pending, tokens)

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
