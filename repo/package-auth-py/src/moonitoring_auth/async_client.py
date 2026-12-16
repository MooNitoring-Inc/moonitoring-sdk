"""The asynchronous client, with the same functions as :class:`~moonitoring_auth.Client`."""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Mapping
from types import TracebackType
from typing import Any

import httpx

from ._core import (
    KEY_FETCH_FAILURES,
    Core,
    Request,
    base_headers,
    check_config,
    given_metadata,
    read_json,
    unreachable,
    with_source,
)
from .access_token import is_jwt, verify_person_token
from .act_as import verify_access_token
from .authorization import AuthorizationOptions, AuthorizationRequest, CallbackParams, PendingAuthorization
from .config import ClientConfig, HeaderSource
from .errors import (
    AccessTokenError,
    ActAsError,
    ActAsReason,
    IdTokenError,
    IdTokenReason,
    KeysUnavailableError,
    StatusError,
)
from .id_token import read_header, verify
from .keys import JwksCache
from .metadata import ProviderMetadata, oauth_document_url, openid_document_url
from .secret import Secret
from .tokens import ActAs, IdTokenClaims, RotatedRefreshToken, Tokens, UserInfo


class AsyncClient:
    """An asynchronous client of one issuer, built with :meth:`discover` or :meth:`from_metadata`. Close it with
    :meth:`aclose`, or use it as an async context manager."""

    def __init__(self, core: Core, http: httpx.AsyncClient, *, owns_http: bool) -> None:
        self._core = core
        self._http = http
        self._owns_http = owns_http
        # One fetch of the keys at a time: who asks while one runs waits and uses its result.
        self._fetching = asyncio.Lock()

    @classmethod
    async def discover(cls, config: ClientConfig, *, http_client: httpx.AsyncClient | None = None) -> AsyncClient:
        """Reads the issuer's metadata (``/.well-known/openid-configuration``, else the OAuth 2.0 one) and builds the
        client. The document must name the configured issuer exactly."""
        check_config(config)
        http = http_client or httpx.AsyncClient(timeout=config.timeout, follow_redirects=False)
        issuer, source = config.resolved_issuer, config.header_source
        headers = base_headers(config)
        try:
            try:
                document = await _get(http, Request("discovery", "GET", openid_document_url(issuer), headers), source)
            except StatusError as error:
                if error.status != 404:
                    raise
                document = await _get(http, Request("discovery", "GET", oauth_document_url(issuer), headers), source)
            metadata = ProviderMetadata.from_document(document, issuer)
        except Exception:
            if http_client is None:
                await http.aclose()
            raise
        return cls(Core(config, metadata), http, owns_http=http_client is None)

    @classmethod
    def from_metadata(
        cls, config: ClientConfig, document: Mapping[str, Any], *, http_client: httpx.AsyncClient | None = None
    ) -> AsyncClient:
        """Builds the client from the issuer's metadata given by the application, checked like a discovered document;
        no discovery call is made, and it must announce ``authorization_response_iss_parameter_supported``. For a server
        that reaches the issuer's endpoints at an address of its own."""
        core = Core(config, given_metadata(config, document))
        http = http_client or httpx.AsyncClient(timeout=config.timeout, follow_redirects=False)
        return cls(core, http, owns_http=http_client is None)

    @property
    def metadata(self) -> ProviderMetadata:
        return self._core.metadata

    @property
    def client_id(self) -> str:
        return self._core.config.client_id

    def authorization_request(self, options: AuthorizationOptions | None = None) -> AuthorizationRequest:
        """The address to send the browser to, with PKCE ``S256``, a fresh ``state`` and ``nonce``; and what to keep
        until the browser comes back. With ``act_as_session``, the Console's address of a Log in as sign-in."""
        return self._core.authorization_request(options or AuthorizationOptions())

    async def finish_sign_in(self, pending: PendingAuthorization, callback: CallbackParams) -> Tokens:
        """Checks the answer (``state``, ``iss``, error), exchanges the code with the PKCE verifier and verifies the ID
        token with the sign-in's ``nonce``. An ID token is required when the sign-in sent a ``nonce``. A Log in as
        sign-in gets ``act_as`` from its verified access token. Without an ID token, an access token that is a JWT is
        verified as an Organization token and gives the tokens their ``subject``."""
        request = self._core.code_exchange(pending, callback)
        await self._prepare_keys()
        tokens = self._core.tokens(await self._send(request))
        try:
            return await self._verified_sign_in(pending, tokens)
        except KeysUnavailableError as error:
            error.refresh_token = _rotated(tokens)
            raise

    async def refresh(self, refresh_token: Secret, params: dict[str, str] | None = None) -> Tokens:
        """Renews the tokens; keep the new refresh token when the answer carries one. A new ID token is verified."""
        return await self._renewed(self._core.refresh(refresh_token, params))

    async def switch_organization(self, refresh_token: Secret, organization_id: str) -> Tokens:
        """Renews the tokens for another Organization of the person. A refusal is an :class:`OAuthError`, such as
        ``organization_not_admitted``; the tokens held until then stay valid."""
        return await self._renewed(self._core.switch_organization(refresh_token, organization_id))

    async def revoke(self, token: Secret, hint: str = "refresh_token") -> None:
        """Revokes a token (RFC 7009): the refresh token at sign-out, or the access token to end a Log in as
        session."""
        response = await self._send(self._core.revocation(token, hint))
        if not 200 <= response.status_code < 300:
            read_json("revocation", response)

    async def userinfo(self, access_token: Secret, subject: str | None = None) -> UserInfo:
        """The person's claims for an access token; refused unless about ``subject`` when it is given."""
        info = UserInfo.from_document(await self._get(self._core.userinfo(access_token)))
        if subject is not None and info.subject != subject:
            raise IdTokenError(IdTokenReason.SUBJECT_MISMATCH)
        return info

    async def verify_id_token(self, id_token: Secret, nonce: Secret | None = None) -> IdTokenClaims:
        """Verifies an ID token against the issuer's keys, and its ``nonce`` when given. The keys are fetched first
        when there are none or they are older than ``keys_max_age``."""
        await self._prepare_keys()
        return await self._verify_id_token(id_token, nonce, grant=False)

    async def _verify_id_token(self, id_token: Secret, nonce: Secret | None, *, grant: bool = True) -> IdTokenClaims:
        expected = self._core.expected(nonce)
        alg, key = await self._key(id_token, expected.algorithms, grant=grant)
        return verify(id_token, alg, key, expected)

    async def aclose(self) -> None:
        if self._owns_http:
            await self._http.aclose()

    async def __aenter__(self) -> AsyncClient:
        return self

    async def __aexit__(
        self, kind: type[BaseException] | None, error: BaseException | None, trace: TracebackType | None
    ) -> None:
        await self.aclose()

    async def _verified_sign_in(self, pending: PendingAuthorization, tokens: Tokens) -> Tokens:
        session = self._core.act_as_session(pending, tokens)
        if tokens.id_token is not None:
            tokens = tokens.with_claims(await self._verify_id_token(tokens.id_token, pending.nonce))
        elif pending.nonce is not None:
            raise IdTokenError(IdTokenReason.MISSING)
        if session is not None:
            return tokens.with_act_as(
                await self._verify_act_as(tokens.access_token, session, tokens.active_organization)
            )
        if tokens.id_token is None:
            return await self._with_access_token_subject(tokens)
        return tokens

    async def _renewed(self, request: Request) -> Tokens:
        await self._prepare_keys()
        tokens = self._core.tokens(await self._send(request))
        if tokens.extra.get("act_as") is not None:
            # A renewal is a person's: a Log in as session has no refresh token.
            raise ActAsError(ActAsReason.UNEXPECTED)
        try:
            if tokens.id_token is not None:
                return tokens.with_claims(await self._verify_id_token(tokens.id_token, None))
            return await self._with_access_token_subject(tokens)
        except KeysUnavailableError as error:
            error.refresh_token = _rotated(tokens)
            raise

    async def _prepare_keys(self) -> None:
        """Before a grant: fetches the keys when there are none or they are older than ``keys_max_age``. A failure
        keeps the last good keys; with none at all, nothing is sent and the refresh token is not spent."""
        keys = self._core.keys
        if self._core.metadata.jwks_uri is None or not keys.needs_fetch():
            return
        await self._fetch_keys(join=True)
        if not keys.has_keys:
            raise _unavailable(keys, "no key set")

    async def _fetch_keys(self, *, join: bool) -> None:
        """Fetches the keys, one fetch at a time. With ``join``, a fetch running when it was asked is waited for and
        its result used; without, only one that started after it was asked."""
        keys = self._core.keys
        ticket = keys.ticket(join=join)
        async with self._fetching:
            if keys.attempted_since(ticket):
                return
            attempt = keys.begin()
            try:
                keys.store(await self._get(self._core.jwks()), attempt)
            except KEY_FETCH_FAILURES as error:
                keys.failed(error)
            finally:
                keys.finish()

    async def _with_access_token_subject(self, tokens: Tokens) -> Tokens:
        """The tokens with the ``sub`` of their access token when it is a JWT, verified as an Organization token of
        this issuer; unchanged when it is not a JWT. Fetching the keys may fail as usual."""
        if not is_jwt(tokens.access_token):
            return tokens
        expected = self._core.expected(None)
        try:
            alg, key = await self._key(tokens.access_token, expected.algorithms, grant=True)
        except IdTokenError as error:
            raise AccessTokenError() from error
        subject = verify_person_token(tokens.access_token, alg, key, expected, tokens.active_organization)
        return tokens.with_access_token_subject(subject)

    async def _verify_act_as(self, access_token: Secret, session: str, organization: str | None) -> ActAs:
        expected = self._core.expected(None)
        try:
            alg, key = await self._key(access_token, expected.algorithms, grant=True)
        except IdTokenError as error:
            raise ActAsError(ActAsReason.INVALID_TOKEN) from error
        return verify_access_token(access_token, alg, key, expected, session, organization)

    async def _key(self, token: Secret, algorithms: tuple[str, ...], *, grant: bool) -> tuple[str, Any]:
        """The key of a token. In a grant's answer: a key held whatever its age, else one more fetch at once; still
        unknown, :class:`KeysUnavailableError` (the answer is rotated: never a plain refusal). In a token the app
        holds: a key held while the set is younger than ``keys_max_stale``; an unknown key fetched again outside the
        cooldown and the pause; still unknown, the unknown-key refusal if the last fetch succeeded."""
        alg, kid = read_header(token, algorithms)
        keys = self._core.keys
        key = keys.find(kid, alg)
        if self._core.metadata.jwks_uri is None:
            if key is None:
                raise IdTokenError(IdTokenReason.UNKNOWN_KEY)
            return alg, key
        if grant:
            if key is None:
                await self._fetch_keys(join=False)
                key = keys.find(kid, alg)
            if key is None:
                raise _unavailable(keys, "the token's key is not among the issuer's keys")
            return alg, key
        if key is None and keys.may_refetch():
            await self._fetch_keys(join=True)
            key = keys.find(kid, alg)
        if key is not None and keys.within_stale():
            return alg, key
        if key is not None or keys.failure is not None:
            raise _unavailable(keys, "the keys are older than keys_max_stale")
        raise IdTokenError(IdTokenReason.UNKNOWN_KEY)

    async def _send(self, request: Request) -> httpx.Response:
        return await _send(self._http, request, self._core.config.header_source)

    async def _get(self, request: Request) -> object:
        return read_json(request.endpoint, await self._send(request))


async def _send(http: httpx.AsyncClient, request: Request, source: HeaderSource | None) -> httpx.Response:
    headers: dict[str, str] | httpx.Headers = request.headers
    if source is not None:
        extra = source()
        headers = with_source(request.headers, await extra if inspect.isawaitable(extra) else extra)
    try:
        return await http.request(
            request.method,
            request.url,
            headers=headers,
            data=request.form,
            follow_redirects=False,
            timeout=httpx.USE_CLIENT_DEFAULT if request.timeout is None else request.timeout,
        )
    except httpx.HTTPError as error:
        raise unreachable(request.endpoint, error) from None


async def _get(http: httpx.AsyncClient, request: Request, source: HeaderSource | None) -> object:
    return read_json(request.endpoint, await _send(http, request, source))


def _rotated(tokens: Tokens) -> RotatedRefreshToken | None:
    """The only part of an answer that could not be verified the app keeps: its rotated refresh token."""
    return RotatedRefreshToken(tokens.refresh_token) if tokens.refresh_token is not None else None


def _unavailable(keys: JwksCache, detail: str) -> KeysUnavailableError:
    """The key-fetch error, with the last failure as its cause."""
    failure = keys.failure
    error = KeysUnavailableError(str(failure) if failure is not None else detail)
    error.__cause__ = failure
    error.__suppress_context__ = True
    return error
