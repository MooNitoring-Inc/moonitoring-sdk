"""The tokens, the claims of a verified ID token, a Log in as session, and the userinfo answer."""

from __future__ import annotations

import dataclasses
import time
from typing import Any

from ._checks import looks_like_uuid
from .errors import InvalidResponseError
from .secret import Secret

#: The members of a token answer that :class:`Tokens` reads; the others stay in ``extra``.
_KNOWN = frozenset(
    {"access_token", "token_type", "expires_in", "refresh_token", "id_token", "scope", "active_organization"}
)


@dataclasses.dataclass(frozen=True)
class IdTokenClaims:
    """Who signed in, as the verified ID token says. Use ``subject``, never the e-mail, to recognize the person."""

    issuer: str
    subject: str
    audience: tuple[str, ...]
    expires_at: int
    issued_at: int
    auth_time: int | None
    authorized_party: str | None
    email: str | None
    email_verified: bool | None
    name: str | None
    given_name: str | None
    family_name: str | None
    picture: str | None
    locale: str | None
    claims: dict[str, Any]

    @classmethod
    def from_claims(cls, claims: dict[str, Any]) -> IdTokenClaims:
        aud = claims["aud"]
        return cls(
            issuer=claims["iss"],
            subject=claims["sub"],
            audience=(aud,) if isinstance(aud, str) else tuple(aud),
            expires_at=int(claims["exp"]),
            issued_at=int(claims["iat"]),
            auth_time=claims.get("auth_time"),
            authorized_party=claims.get("azp"),
            email=claims.get("email"),
            email_verified=claims.get("email_verified"),
            name=claims.get("name"),
            given_name=claims.get("given_name"),
            family_name=claims.get("family_name"),
            picture=claims.get("picture"),
            locale=claims.get("locale"),
            claims=claims,
        )


@dataclasses.dataclass(frozen=True)
class UserInfo:
    """The person's claims from the userinfo endpoint."""

    subject: str
    email: str | None
    email_verified: bool | None
    name: str | None
    given_name: str | None
    family_name: str | None
    picture: str | None
    locale: str | None
    claims: dict[str, Any]

    @classmethod
    def from_document(cls, document: Any) -> UserInfo:
        if not isinstance(document, dict) or not isinstance(document.get("sub"), str):
            raise InvalidResponseError("userinfo", "the answer has no subject")
        return cls(
            subject=document["sub"],
            email=document.get("email"),
            email_verified=document.get("email_verified"),
            name=document.get("name"),
            given_name=document.get("given_name"),
            family_name=document.get("family_name"),
            picture=document.get("picture"),
            locale=document.get("locale"),
            claims=document,
        )


@dataclasses.dataclass(frozen=True)
class ActAs:
    """A Log in as session, as its verified access token says: ``subject`` is the person acted as, ``actor`` the
    MooNitoring staff member acting, ``ends_at`` the session's end in seconds since the epoch. It is never renewed."""

    session: str
    subject: str
    actor: str
    ends_at: int


@dataclasses.dataclass(frozen=True, repr=False)
class RotatedRefreshToken:
    """The refresh token of an answer that could not be verified for want of the issuer's keys: the only thing such an
    answer gives the app. Never shown by ``repr``."""

    value: Secret

    def __repr__(self) -> str:
        return "RotatedRefreshToken(redacted)"


@dataclasses.dataclass(frozen=True, repr=False)
class Tokens:
    """The tokens of a sign-in or a refresh. Never shown by ``repr``.

    Keep ``refresh_token`` where only this application reads it: the operating system's credential store, or the
    server's session. ``active_organization`` is the Organization the tokens work in, none when the person has several
    and chose none (an id that is not a UUID is dropped). ``act_as`` is set for a Log in as session, whose answer has
    no refresh token and no ID token. ``subject`` is who the tokens are for, when something verified says it.
    """

    access_token: Secret
    refresh_token: Secret | None
    id_token: Secret | None
    expires_at: float | None
    scope: str | None
    id_token_claims: IdTokenClaims | None
    extra: dict[str, Any]
    active_organization: str | None = None
    act_as: ActAs | None = None
    access_token_subject: str | None = None

    @property
    def subject(self) -> str | None:
        """The verified ID token's ``sub``, else the Log in as session's person, else the verified access token's
        ``sub``; none when nothing verified names the person (an opaque access token without an ID token)."""
        if self.id_token_claims is not None:
            return self.id_token_claims.subject
        if self.act_as is not None:
            return self.act_as.subject
        return self.access_token_subject

    @classmethod
    def from_response(cls, document: Any) -> Tokens:
        if not isinstance(document, dict):
            raise InvalidResponseError("token", "the answer is not a JSON object")
        access_token = document.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise InvalidResponseError("token", "the answer has no access token")
        if str(document.get("token_type", "")).lower() != "bearer":
            raise InvalidResponseError("token", "the token type is not Bearer")
        expires_in = document.get("expires_in")
        organization = document.get("active_organization")
        return cls(
            access_token=Secret(access_token),
            refresh_token=Secret(document["refresh_token"]) if document.get("refresh_token") else None,
            id_token=Secret(document["id_token"]) if document.get("id_token") else None,
            expires_at=time.time() + int(expires_in) if isinstance(expires_in, int) else None,
            scope=document.get("scope"),
            id_token_claims=None,
            extra={key: value for key, value in document.items() if key not in _KNOWN},
            active_organization=organization if looks_like_uuid(organization) else None,
        )

    def with_claims(self, claims: IdTokenClaims) -> Tokens:
        return dataclasses.replace(self, id_token_claims=claims)

    def with_act_as(self, act_as: ActAs) -> Tokens:
        return dataclasses.replace(self, act_as=act_as)

    def with_access_token_subject(self, subject: str) -> Tokens:
        return dataclasses.replace(self, access_token_subject=subject)

    def expires_within(self, seconds: float) -> bool:
        """Whether the access token expires within ``seconds``: time to refresh it."""
        return self.expires_at is not None and time.time() + seconds >= self.expires_at

    @property
    def scopes(self) -> tuple[str, ...]:
        return tuple((self.scope or "").split())

    def __repr__(self) -> str:
        return (
            f"Tokens(expires_at={self.expires_at!r}, scope={self.scope!r}, "
            f"active_organization={self.active_organization!r}, act_as={self.act_as!r}, "
            f"has_refresh_token={self.refresh_token is not None}, has_id_token={self.id_token is not None})"
        )
