"""What can go wrong. No error ever carries a token, a code, a verifier or a secret."""

from __future__ import annotations

import enum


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
    """An endpoint answered with an unexpected status and no OAuth error."""

    def __init__(self, endpoint: str, status: int) -> None:
        super().__init__(f"the {endpoint} endpoint answered with status {status}")
        self.endpoint = endpoint
        self.status = status


class OAuthError(MoonitoringAuthError):
    """The authorization server refused the request, such as ``invalid_grant`` for a revoked refresh token."""

    def __init__(self, error: str, description: str | None = None) -> None:
        super().__init__(f"the authorization server refused the request: {error}")
        self.error = error
        self.description = description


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


class TimedOutError(MoonitoringAuthError):
    """The person did not come back from the browser in time."""


class ListenerError(MoonitoringAuthError):
    """The loopback listener of a native sign-in failed."""


class BrowserError(MoonitoringAuthError):
    """The browser could not be opened."""
