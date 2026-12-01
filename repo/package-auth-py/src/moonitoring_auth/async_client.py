"""The asynchronous client, with the same functions as :class:`~moonitoring_auth.Client`."""

from __future__ import annotations

from types import TracebackType

import httpx

from ._core import Core, Request, base_headers, read_json, unreachable
from .authorization import AuthorizationOptions, AuthorizationRequest, CallbackParams, PendingAuthorization
from .config import ClientConfig
from .errors import IdTokenError, IdTokenReason, StatusError
from .id_token import read_header, verify
from .metadata import ProviderMetadata, oauth_document_url, openid_document_url
from .secret import Secret
from .tokens import IdTokenClaims, Tokens, UserInfo


class AsyncClient:
    """An asynchronous client of one issuer, built with :meth:`discover`. Close it with :meth:`aclose`, or use it as
    an async context manager."""

    def __init__(self, core: Core, http: httpx.AsyncClient, *, owns_http: bool) -> None:
        self._core = core
        self._http = http
        self._owns_http = owns_http

    @classmethod
    async def discover(cls, config: ClientConfig, *, http_client: httpx.AsyncClient | None = None) -> AsyncClient:
        """Reads the issuer's metadata (``/.well-known/openid-configuration``, else the OAuth 2.0 one) and builds the
        client. The document must name the configured issuer exactly."""
        http = http_client or httpx.AsyncClient(timeout=config.timeout, follow_redirects=False)
        issuer = config.resolved_issuer
        headers = base_headers(config)
        try:
            try:
                document = await _get(http, Request("discovery", "GET", openid_document_url(issuer), headers))
            except StatusError as error:
                if error.status != 404:
                    raise
                document = await _get(http, Request("discovery", "GET", oauth_document_url(issuer), headers))
            metadata = ProviderMetadata.from_document(document, issuer)
        except Exception:
            if http_client is None:
                await http.aclose()
            raise
        return cls(Core(config, metadata), http, owns_http=http_client is None)

    @property
    def metadata(self) -> ProviderMetadata:
        return self._core.metadata

    @property
    def client_id(self) -> str:
        return self._core.config.client_id

    def authorization_request(self, options: AuthorizationOptions | None = None) -> AuthorizationRequest:
        """The address to send the browser to, with PKCE ``S256``, a fresh ``state`` and ``nonce``; and what to keep
        until the browser comes back."""
        return self._core.authorization_request(options or AuthorizationOptions())

    async def finish_sign_in(self, pending: PendingAuthorization, callback: CallbackParams) -> Tokens:
        """Checks the answer (``state``, ``iss``, error), exchanges the code with the PKCE verifier and verifies the ID
        token with the sign-in's ``nonce``. An ID token is required when the sign-in sent a ``nonce``."""
        tokens = self._core.tokens(await _send(self._http, self._core.code_exchange(pending, callback)))
        if tokens.id_token is not None:
            return tokens.with_claims(await self.verify_id_token(tokens.id_token, pending.nonce))
        if pending.nonce is not None:
            raise IdTokenError(IdTokenReason.MISSING)
        return tokens

    async def refresh(self, refresh_token: Secret, params: dict[str, str] | None = None) -> Tokens:
        """Renews the tokens; keep the new refresh token when the answer carries one. A new ID token is verified."""
        tokens = self._core.tokens(await _send(self._http, self._core.refresh(refresh_token, params)))
        if tokens.id_token is not None:
            return tokens.with_claims(await self.verify_id_token(tokens.id_token, None))
        return tokens

    async def revoke(self, token: Secret, hint: str = "refresh_token") -> None:
        """Revokes a token (RFC 7009), such as the refresh token at sign-out."""
        response = await _send(self._http, self._core.revocation(token, hint))
        if not 200 <= response.status_code < 300:
            read_json("revocation", response)

    async def userinfo(self, access_token: Secret, subject: str | None = None) -> UserInfo:
        """The person's claims for an access token; refused unless about ``subject`` when it is given."""
        info = UserInfo.from_document(await _get(self._http, self._core.userinfo(access_token)))
        if subject is not None and info.subject != subject:
            raise IdTokenError(IdTokenReason.SUBJECT_MISMATCH)
        return info

    async def verify_id_token(self, id_token: Secret, nonce: Secret | None = None) -> IdTokenClaims:
        """Verifies an ID token against the issuer's keys, and its ``nonce`` when given."""
        expected = self._core.expected(nonce)
        alg, kid = read_header(id_token, expected.algorithms)
        key, may_fetch = self._core.keys.lookup(kid, alg)
        if key is None:
            if not may_fetch:
                raise IdTokenError(IdTokenReason.UNKNOWN_KEY)
            self._core.keys.store(await _get(self._http, self._core.jwks()))
            key = self._core.keys.select_fetched(kid, alg)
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


async def _send(http: httpx.AsyncClient, request: Request) -> httpx.Response:
    try:
        return await http.request(request.method, request.url, headers=request.headers, data=request.form)
    except httpx.HTTPError as error:
        raise unreachable(request.endpoint, error) from None


async def _get(http: httpx.AsyncClient, request: Request) -> object:
    return read_json(request.endpoint, await _send(http, request))
