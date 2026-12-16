"""What can go wrong. No error ever carries a token, a code, a verifier or a secret."""

from __future__ import annotations

import enum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .tokens import RotatedRefreshToken


class MoonitoringAuthError(Exception):
    """Every error of this package."""


class ConfigurationError(MoonitoringAuthError):
    """The application's configuration cannot work, such as a missing redirect URI."""


class DiscoveryError(MoonitoringAuthError):
    """The issuer's discovery document is missing, malformed or names another issuer."""


class UnreachableError(MoonitoringAuthError):
    """An endpoint could not be reached."""

    def __init__(self, endpoint: str, detail: str) -> None:
        super().__init__(f"the {endpoint} endpoint could not be reached: {detail}")
        self.endpoint = endpoint


class StatusError(MoonitoringAuthError):
    """An endpoint answered with an unexpected status and no error code of the issuer."""

    def __init__(self, endpoint: str, status: int, message: str | None = None) -> None:
        super().__init__(message or f"the {endpoint} endpoint answered with status {status}")
        self.endpoint = endpoint
        self.status = status


class TooManyRequestsError(StatusError):
    """The issuer is receiving too many requests (status 429). ``retry_after`` is the wait it asked for, in seconds,
    when it gave a number of seconds."""

    def __init__(self, endpoint: str, retry_after: int | None) -> None:
        super().__init__(endpoint, 429, f"the {endpoint} endpoint is receiving too many requests")
        self.retry_after = retry_after


class OAuthErrorKind(str, enum.Enum):
    """The error codes an application acts on, whichever spelling the issuer used (``organization_not_admitted`` or
    the Problem Details slug ``organization-not-admitted``). ``OTHER`` for a code this client does not know."""

    INVALID_REQUEST = "invalid_request"
    INVALID_CLIENT = "invalid_client"
    INVALID_GRANT = "invalid_grant"
    UNAUTHORIZED_CLIENT = "unauthorized_client"
    UNSUPPORTED_GRANT_TYPE = "unsupported_grant_type"
    INVALID_SCOPE = "invalid_scope"
    INVALID_TARGET = "invalid_target"
    ACCESS_DENIED = "access_denied"
    SERVER_ERROR = "server_error"
    TEMPORARILY_UNAVAILABLE = "temporarily_unavailable"
    ORGANIZATION_NOT_ADMITTED = "organization_not_admitted"
    REAUTHENTICATION_REQUIRED = "reauthentication_required"
    REFUSED_WHILE_ACTING_AS = "refused_while_acting_as"
    OTHER = "other"

    @classmethod
    def of(cls, code: str) -> OAuthErrorKind:
        """The kind of a code as received."""
        try:
            return cls(code.replace("-", "_"))
        except ValueError:
            return cls.OTHER


class OAuthError(MoonitoringAuthError):
    """The authorization server refused the request with its own code, such as ``invalid_grant`` for a revoked refresh
    token or ``organization_not_admitted`` when the app may not work in that Organization.

    ``error`` is the code as received, ``kind`` the same code normalized. ``refusal`` says why an Organization is not
    admitted (``blocked``, ``not_listed``, ``not_installed``, ``inactive``, ``not_a_member``), ``reason`` is the reason
    of a ``blocked`` rule, ``organization`` the Organization a Problem Details names, ``status`` the HTTP status (none
    for an error the browser brought back). Every text is the issuer's, cut short and without control characters.
    """

    def __init__(
        self,
        error: str,
        description: str | None = None,
        *,
        refusal: str | None = None,
        reason: str | None = None,
        organization: str | None = None,
        status: int | None = None,
    ) -> None:
        message = f"the authorization server refused the request: {error}"
        super().__init__(message + (f" ({refusal})" if refusal else ""))
        self.error = error
        self.description = description
        self.refusal = refusal
        self.reason = reason
        self.organization = organization
        self.status = status

    @property
    def kind(self) -> OAuthErrorKind:
        return OAuthErrorKind.of(self.error)


class InvalidResponseError(MoonitoringAuthError):
    """An endpoint answered something this client cannot use."""

    def __init__(self, endpoint: str, detail: str) -> None:
        super().__init__(f"the {endpoint} endpoint answered something unusable: {detail}")
        self.endpoint = endpoint


class CallbackReason(enum.Enum):
    """Why the answer the browser brought back was refused."""

    MISSING_STATE = "the answer carries no state"
    STATE_MISMATCH = "the answer's state is not the one sent"
    MISSING_ISSUER = "the answer carries no issuer"
    ISSUER_MISMATCH = "the answer names another issuer"
    MISSING_CODE = "the answer carries no code"
    DUPLICATE_PARAMETER = "the answer repeats a parameter"


class CallbackError(MoonitoringAuthError):
    """The answer the browser brought back is refused."""

    def __init__(self, reason: CallbackReason) -> None:
        super().__init__(f"the sign-in's answer was refused: {reason.value}")
        self.reason = reason


class AccessDeniedError(MoonitoringAuthError):
    """The person declined the sign-in (``error=access_denied``)."""

    def __init__(self) -> None:
        super().__init__("the person declined the sign-in")


class IdTokenReason(enum.Enum):
    """Why an ID token was refused."""

    MISSING = "no ID token was issued"
    MALFORMED = "the ID token is malformed"
    UNSUPPORTED_ALGORITHM = "the ID token is signed with an algorithm that is not accepted"
    UNKNOWN_KEY = "the ID token is signed with an unknown key"
    BAD_SIGNATURE = "the ID token's signature is invalid"
    ISSUER_MISMATCH = "the ID token was issued by another issuer"
    AUDIENCE_MISMATCH = "the ID token was issued for another client"
    AUTHORIZED_PARTY_MISMATCH = "the ID token's authorized party is another client"
    EXPIRED = "the ID token has expired"
    NOT_YET_VALID = "the ID token is not valid yet"
    MISSING_NONCE = "the ID token carries no nonce"
    NONCE_MISMATCH = "the ID token's nonce is not the one sent"
    MISSING_CLAIM = "the ID token lacks a required claim"
    SUBJECT_MISMATCH = "the userinfo answer is about another subject"


class IdTokenError(MoonitoringAuthError):
    """An ID token was refused."""

    def __init__(self, reason: IdTokenReason) -> None:
        super().__init__(f"the ID token was refused: {reason.value}")
        self.reason = reason


class KeysUnavailableError(MoonitoringAuthError):
    """The issuer's keys could not be fetched, whatever the cause (unreachable, a timeout, a status such as 429, 503 or
    a proxy's 401, a body that is not a key set); the cause is chained.

    ``refresh_token`` is the rotated refresh token when the grant was already answered (the one sent is spent): after a
    renewal keep it in the session (``WebSession.keep_rotated_refresh_token``) and renew again later; after a sign-in
    revoke it and start again. ``None`` when nothing was sent. The other tokens of the answer are not verified, so
    the error does not carry them."""

    def __init__(self, detail: str, refresh_token: RotatedRefreshToken | None = None) -> None:
        super().__init__(f"the issuer's keys could not be fetched: {detail}")
        self.refresh_token = refresh_token


class AccessTokenError(MoonitoringAuthError):
    """The access token of a sign-in without an ID token is a JWT, but not a valid Organization token of this issuer
    for this app."""

    def __init__(self) -> None:
        super().__init__("the access token is not a valid Organization token of this issuer")


class TimedOutError(MoonitoringAuthError):
    """The person did not come back from the browser in time."""


class ListenerError(MoonitoringAuthError):
    """The loopback listener of a native sign-in failed."""


class BrowserError(MoonitoringAuthError):
    """The browser could not be opened."""


class ActAsReason(enum.Enum):
    """Why a Log in as sign-in, or its session, was refused."""

    INVALID_SESSION = "the launch names no Log in as session"
    MISSING = "the answer is not the token of a Log in as session"
    UNEXPECTED = "a person's sign-in got the token of a Log in as session"
    SESSION_MISMATCH = "the token belongs to another Log in as session"
    INVALID_TOKEN = "the token of the Log in as session is not valid"  # noqa: S105 (a reason, not a password)
    ENDED = "the Log in as session has ended"


class ActAsError(MoonitoringAuthError):
    """A Log in as sign-in, or its session, was refused."""

    def __init__(self, reason: ActAsReason) -> None:
        super().__init__(f"the Log in as session was refused: {reason.value}")
        self.reason = reason
