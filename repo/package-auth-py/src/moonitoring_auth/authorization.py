"""The authorization request, and the checks of the answer the browser brings back."""

from __future__ import annotations

import base64
import dataclasses
import hashlib
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .errors import AccessDeniedError, CallbackError, CallbackReason, ConfigurationError, OAuthError
from .metadata import ProviderMetadata
from .refusals import is_error_code, printable
from .secret import Secret

_RESERVED = frozenset(
    {
        "response_type",
        "client_id",
        "redirect_uri",
        "scope",
        "state",
        "nonce",
        "code_challenge",
        "code_challenge_method",
        "client_secret",
    }
)


def challenge_of(verifier: str) -> str:
    """``BASE64URL(SHA256(verifier))`` without padding (RFC 7636, ``S256``)."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


@dataclasses.dataclass(frozen=True)
class AuthorizationOptions:
    """What one sign-in asks for, beyond the configuration. ``params`` are other parameters the issuer understands,
    such as ``ui_locales``; those the client sets itself (``state``, ``nonce``...) are refused.

    ``act_as_session`` starts a Log in as sign-in for the session the Console launched: the browser goes to the
    configured ``act_as_endpoint``, and ``scopes``, ``prompt``, ``login_hint`` and ``params`` are ignored."""

    redirect_uri: str | None = None
    scopes: tuple[str, ...] | None = None
    prompt: str | None = None
    login_hint: str | None = None
    params: tuple[tuple[str, str], ...] = ()
    act_as_session: str | None = None


@dataclasses.dataclass(frozen=True, repr=False)
class PendingAuthorization:
    """What the callback of one sign-in needs. Keep it for this browser only (a sealed, HttpOnly cookie), for a few
    minutes at most. Never shown by ``repr``. ``act_as_session`` is the Log in as session it was started for."""

    state: Secret
    nonce: Secret | None
    verifier: Secret
    redirect_uri: str
    act_as_session: str | None = None

    def __repr__(self) -> str:
        return f"PendingAuthorization(redirect_uri={self.redirect_uri!r}, act_as={self.act_as_session is not None})"


@dataclasses.dataclass(frozen=True)
class AuthorizationRequest:
    """The address to send the browser to (it carries the ``state``, ``nonce`` and challenge: do not log it), and what
    to keep until it comes back."""

    url: str
    pending: PendingAuthorization


def build_request(
    metadata: ProviderMetadata,
    client_id: str,
    redirect_uri: str,
    scopes: tuple[str, ...],
    options: AuthorizationOptions,
) -> AuthorizationRequest:
    """PKCE ``S256``, a fresh ``state`` and, when the scopes include ``openid``, a fresh ``nonce``. No scopes write no
    ``scope``: an app that asks for Organization access only."""
    for name, _ in options.params:
        if name in _RESERVED:
            raise ConfigurationError(f"the parameter {name} is set by the client itself")
    verifier = Secret.random()
    state = Secret.random()
    nonce = Secret.random() if "openid" in scopes else None
    params = [
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
    ]
    scope = " ".join(name for name in scopes if name)
    if scope:
        params.append(("scope", scope))
    params += [
        ("state", state.expose()),
        ("code_challenge", challenge_of(verifier.expose())),
        ("code_challenge_method", "S256"),
    ]
    if nonce is not None:
        params.append(("nonce", nonce.expose()))
    if options.prompt is not None:
        params.append(("prompt", options.prompt))
    if options.login_hint is not None:
        params.append(("login_hint", options.login_hint))
    params.extend(options.params)
    url = with_query(metadata.authorization_endpoint, params)
    return AuthorizationRequest(url, PendingAuthorization(state, nonce, verifier, redirect_uri))


def build_act_as_request(endpoint: str, client_id: str, redirect_uri: str, session: str) -> AuthorizationRequest:
    """A Log in as sign-in at the Console's ``endpoint``: PKCE ``S256``, a fresh ``state`` and the ``session``; no
    ``nonce`` and no ``scope``."""
    verifier = Secret.random()
    state = Secret.random()
    params = [
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("code_challenge", challenge_of(verifier.expose())),
        ("code_challenge_method", "S256"),
        ("state", state.expose()),
        ("session", session),
    ]
    pending = PendingAuthorization(state, None, verifier, redirect_uri, act_as_session=session)
    return AuthorizationRequest(with_query(endpoint, params), pending)


def with_query(address: str, params: list[tuple[str, str]]) -> str:
    """``address`` with ``params`` added to its query."""
    parts = urlsplit(address)
    query = "&".join(filter(None, [parts.query, urlencode(params)]))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))


@dataclasses.dataclass(frozen=True, repr=False)
class CallbackParams:
    """The parameters of the redirect: a ``code`` or an ``error``, the ``state`` and the ``iss`` of RFC 9207."""

    code: Secret | None
    state: str | None
    iss: str | None
    error: str | None
    error_description: str | None

    @classmethod
    def from_query(cls, query: str) -> CallbackParams:
        """Reads the query string of the redirect (without the ``?``). A parameter that appears twice is refused."""
        values: dict[str, str] = {}
        for name, value in parse_qsl(query, keep_blank_values=True):
            if name in values:
                raise CallbackError(CallbackReason.DUPLICATE_PARAMETER)
            values[name] = value
        code = values.get("code")
        return cls(
            code=Secret(code) if code is not None else None,
            state=values.get("state"),
            iss=values.get("iss"),
            error=values.get("error"),
            error_description=values.get("error_description"),
        )

    @classmethod
    def from_url(cls, url: str) -> CallbackParams:
        """Reads the parameters of the redirect's full address."""
        return cls.from_query(urlsplit(url).query)

    def __repr__(self) -> str:
        return f"CallbackParams(iss={self.iss!r}, error={self.error!r})"


def check_callback(pending: PendingAuthorization, params: CallbackParams, metadata: ProviderMetadata) -> Secret:
    """The code of a good answer: the ``state`` sent (constant time), the issuer's ``iss`` (required when the issuer
    announces it, RFC 9207, except for a Log in as sign-in: the Console sends none), no ``error``, and a ``code``."""
    if params.state is None:
        raise CallbackError(CallbackReason.MISSING_STATE)
    if not pending.state.matches(params.state):
        raise CallbackError(CallbackReason.STATE_MISMATCH)
    if params.iss is not None and params.iss != metadata.issuer:
        raise CallbackError(CallbackReason.ISSUER_MISMATCH)
    announced = metadata.authorization_response_iss_parameter_supported and pending.act_as_session is None
    if params.iss is None and announced:
        raise CallbackError(CallbackReason.MISSING_ISSUER)
    if params.error is not None:
        if params.error == "access_denied":
            raise AccessDeniedError()
        code = params.error if is_error_code(params.error) else "invalid_error_code"
        raise OAuthError(code, printable(params.error_description))
    if params.code is None or not params.code.expose():
        raise CallbackError(CallbackReason.MISSING_CODE)
    return params.code
