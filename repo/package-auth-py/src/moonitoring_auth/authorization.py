"""The authorization request, and the checks of the answer the browser brings back."""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .errors import AccessDeniedError, CallbackError, CallbackReason, ConfigurationError, OAuthError
from .metadata import ProviderMetadata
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
_ERROR_CODE = re.compile(r"^[\x20\x21\x23-\x5b\x5d-\x7e]{1,128}$")


def challenge_of(verifier: str) -> str:
    """``BASE64URL(SHA256(verifier))`` without padding (RFC 7636, ``S256``)."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


@dataclasses.dataclass(frozen=True)
class AuthorizationOptions:
    """What one sign-in asks for, beyond the configuration. ``params`` are other parameters the issuer understands,
    such as ``ui_locales``; those the client sets itself (``state``, ``nonce``...) are refused."""

    redirect_uri: str | None = None
    scopes: tuple[str, ...] | None = None
    prompt: str | None = None
    login_hint: str | None = None
    params: tuple[tuple[str, str], ...] = ()


@dataclasses.dataclass(frozen=True, repr=False)
class PendingAuthorization:
    """What the callback of one sign-in needs. Keep it for this browser only (a sealed, HttpOnly cookie), for a few
    minutes at most. Never shown by ``repr``."""

    state: Secret
    nonce: Secret | None
    verifier: Secret
    redirect_uri: str

    def __repr__(self) -> str:
        return f"PendingAuthorization(redirect_uri={self.redirect_uri!r})"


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
    """PKCE ``S256``, a fresh ``state`` and, when the scopes include ``openid``, a fresh ``nonce``."""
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
        ("scope", " ".join(scopes)),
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
    parts = urlsplit(metadata.authorization_endpoint)
    query = "&".join(filter(None, [parts.query, urlencode(params)]))
    url = urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))
    return AuthorizationRequest(url, PendingAuthorization(state, nonce, verifier, redirect_uri))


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
    announces it, RFC 9207), no ``error``, and a ``code``."""
    if params.state is None:
        raise CallbackError(CallbackReason.MISSING_STATE)
    if not pending.state.matches(params.state):
        raise CallbackError(CallbackReason.STATE_MISMATCH)
    if params.iss is not None and params.iss != metadata.issuer:
        raise CallbackError(CallbackReason.ISSUER_MISMATCH)
    if params.iss is None and metadata.authorization_response_iss_parameter_supported:
        raise CallbackError(CallbackReason.MISSING_ISSUER)
    if params.error is not None:
        if params.error == "access_denied":
            raise AccessDeniedError()
        code = params.error if _ERROR_CODE.match(params.error) else "invalid_error_code"
        raise OAuthError(code, printable(params.error_description))
    if params.code is None or not params.code.expose():
        raise CallbackError(CallbackReason.MISSING_CODE)
    return params.code


def printable(text: str | None) -> str | None:
    """A server's text, cut short and without control characters, before it enters an error message."""
    if text is None:
        return None
    return "".join(character for character in text if character.isprintable())[:300]
