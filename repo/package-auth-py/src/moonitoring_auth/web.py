"""The sign-in of a web app's server: the pending sign-in and the session in cookies sealed with AES-256-GCM, and the
page to return to restricted to this site. The page never sees a token."""

from __future__ import annotations

import base64
import dataclasses
import json
import os
import time
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .authorization import PendingAuthorization
from .errors import ActAsError, ActAsReason, ConfigurationError, IdTokenError, IdTokenReason
from .secret import Secret
from .tokens import ActAs, RotatedRefreshToken, Tokens

_NONCE_BYTES = 12
_MAX_SEALED = 3800
_SIGN_IN_LIFETIME = 600
_SESSION = b"moonitoring-auth-session-v1"
_SIGN_IN = b"moonitoring-auth-sign-in-v1"


def safe_return_to(candidate: str | None) -> str:
    """``candidate`` when it is a path of this site, else ``/``: ``//evil.example``, ``/\\evil.example``,
    ``https://evil.example`` and ``javascript:`` all become ``/``, so a link cannot use the sign-in as an open
    redirect."""
    if (
        candidate
        and candidate.startswith("/")
        and not candidate.startswith("//")
        and "\\" not in candidate
        and all(character.isprintable() for character in candidate)
        and len(candidate) <= 2048
    ):
        return candidate
    return "/"


@dataclasses.dataclass(frozen=True, repr=False)
class WebSession:
    """A signed-in person's session on a web app's server. Immutable; never shown by ``repr``.

    ``active_organization`` is the Organization it works in. ``act_as`` is set for a Log in as session: a staff member
    acting as ``subject`` until ``act_as.ends_at``, with no refresh token, never renewed. ``app_data`` is the app's own
    small JSON value, kept in the sealed session and across renewals; set it with :meth:`with_app_data`.
    ``subject_from_access_token`` says the person was named by the access token (no ID token, not Log in as): a
    renewal must then name the same person again."""

    access_token: Secret
    refresh_token: Secret | None
    expires_at: float | None
    subject: str
    name: str | None
    email: str | None
    active_organization: str | None = None
    act_as: ActAs | None = None
    app_data: Any = None
    subject_from_access_token: bool = False

    @classmethod
    def from_sign_in(cls, tokens: Tokens) -> WebSession:
        """The session of a finished sign-in, for the tokens' verified ``subject``: from the ID token, the Log in as
        session or the access token. Name and e-mail come from the ID token only."""
        act_as = tokens.act_as
        if act_as is not None:
            expires_at = act_as.ends_at if tokens.expires_at is None else min(tokens.expires_at, act_as.ends_at)
            return cls(
                tokens.access_token, None, expires_at, act_as.subject, None, None, tokens.active_organization, act_as
            )
        subject, claims = tokens.subject, tokens.id_token_claims
        if subject is None:
            raise IdTokenError(IdTokenReason.MISSING)
        return cls(
            tokens.access_token,
            tokens.refresh_token,
            tokens.expires_at,
            subject,
            claims.name if claims else None,
            claims.email if claims else None,
            tokens.active_organization,
            subject_from_access_token=claims is None,
        )

    def refreshed(self, tokens: Tokens) -> WebSession:
        """The same person with the tokens of a refresh or an Organization switch; refused when its ID token names
        another person (or names nobody, when the access token named the person), and for a Log in as session, which
        is never renewed. ``app_data`` is kept."""
        if self.act_as is not None:
            raise ActAsError(ActAsReason.ENDED)
        if tokens.subject is None and self.subject_from_access_token:
            raise IdTokenError(IdTokenReason.SUBJECT_MISMATCH)
        if tokens.subject is not None and tokens.subject != self.subject:
            raise IdTokenError(IdTokenReason.SUBJECT_MISMATCH)
        return dataclasses.replace(
            self,
            access_token=tokens.access_token,
            refresh_token=tokens.refresh_token or self.refresh_token,
            expires_at=tokens.expires_at,
            active_organization=tokens.active_organization,
        )

    def keep_rotated_refresh_token(self, rotated: RotatedRefreshToken) -> WebSession:
        """The same session keeping the rotated refresh token of a renewal whose keys could not be fetched
        (:class:`~moonitoring_auth.KeysUnavailableError` ``.refresh_token``): the one sent is already spent. The access
        token is marked to renew, so the next request renews and verifies again."""
        if not isinstance(rotated, RotatedRefreshToken):
            raise ConfigurationError("keep_rotated_refresh_token takes the refresh token of a KeysUnavailableError")
        return dataclasses.replace(self, refresh_token=rotated.value, expires_at=0.0)

    def with_app_data(self, data: Any) -> WebSession:
        """A copy of the session holding ``data``, which must be JSON (``None`` clears it). Keep it small: the sealed
        session must still fit in a cookie."""
        try:
            kept = json.loads(json.dumps(data, allow_nan=False))
        except (TypeError, ValueError, RecursionError):
            # The value stays out of the error: it may be private to the app.
            raise ConfigurationError("the app data is not JSON") from None
        return dataclasses.replace(self, app_data=kept)

    def needs_refresh(self, margin: float = 60.0) -> bool:
        return self.expires_at is not None and time.time() + margin >= self.expires_at

    def has_ended(self) -> bool:
        """Whether this is a Log in as session at or after its end. A person's session never ends: it is renewed."""
        return self.act_as is not None and time.time() >= self.act_as.ends_at

    def revocation(self) -> tuple[Secret, str] | None:
        """The token to revoke at sign-out and its hint: the refresh token, or the access token of a Log in as
        session, which ends it."""
        if self.act_as is not None:
            return self.access_token, "access_token"
        if self.refresh_token is not None:
            return self.refresh_token, "refresh_token"
        return None

    def __repr__(self) -> str:
        return (
            f"WebSession(expires_at={self.expires_at!r}, active_organization={self.active_organization!r}, "
            f"act_as={self.act_as is not None})"
        )


class CookieSealer:
    """Seals cookies with a 32-byte key only the server holds, the same on every instance."""

    def __init__(self, key: bytes) -> None:
        if len(key) != 32:
            raise ConfigurationError("the cookie key must be 32 bytes")
        self._cipher = AESGCM(key)

    def __repr__(self) -> str:
        return "CookieSealer(redacted)"

    def seal_sign_in(self, pending: PendingAuthorization, return_to: str) -> str:
        """Seals a sign-in on its way and the page to return to; it opens for ten minutes."""
        return self._seal(
            {
                "state": pending.state.expose(),
                "nonce": pending.nonce.expose() if pending.nonce else None,
                "verifier": pending.verifier.expose(),
                "redirect_uri": pending.redirect_uri,
                "act_as_session": pending.act_as_session,
                "return_to": safe_return_to(return_to),
                "started_at": int(time.time()),
            },
            _SIGN_IN,
        )

    def open_sign_in(self, sealed: str) -> tuple[PendingAuthorization, str] | None:
        """The pending sign-in and the page to return to, or ``None`` when changed, foreign or too old."""
        opened = self._open(sealed, _SIGN_IN)
        if opened is None:
            return None
        try:
            age = time.time() - int(opened["started_at"])
            if not 0 <= age < _SIGN_IN_LIFETIME:
                return None
            nonce, session = opened.get("nonce"), opened.get("act_as_session")
            if session is not None and not isinstance(session, str):
                return None
            pending = PendingAuthorization(
                Secret(opened["state"]),
                Secret(nonce) if nonce else None,
                Secret(opened["verifier"]),
                opened["redirect_uri"],
                session,
            )
            return pending, safe_return_to(opened["return_to"])
        except (KeyError, TypeError, ValueError):
            return None

    def seal_session(self, session: WebSession) -> str:
        return self._seal(
            {
                "access_token": session.access_token.expose(),
                "refresh_token": session.refresh_token.expose() if session.refresh_token else None,
                "expires_at": session.expires_at,
                "subject": session.subject,
                "name": session.name,
                "email": session.email,
                "active_organization": session.active_organization,
                "act_as": _act_as_member(session.act_as),
                "app_data": session.app_data,
                "subject_from_access_token": session.subject_from_access_token,
            },
            _SESSION,
        )

    def open_session(self, sealed: str) -> WebSession | None:
        opened = self._open(sealed, _SESSION)
        if opened is None:
            return None
        try:
            refresh, organization = opened.get("refresh_token"), opened.get("active_organization")
            # Required: a session sealed without it does not open, and the person signs in again.
            from_access_token = opened["subject_from_access_token"]
            if (organization is not None and not isinstance(organization, str)) or not isinstance(
                from_access_token, bool
            ):
                return None
            return WebSession(
                Secret(opened["access_token"]),
                Secret(refresh) if refresh else None,
                opened.get("expires_at"),
                opened["subject"],
                opened.get("name"),
                opened.get("email"),
                organization,
                _act_as_of(opened.get("act_as"), opened["subject"]),
                opened.get("app_data"),
                from_access_token,
            )
        except (KeyError, TypeError, ValueError):
            return None

    def _seal(self, value: dict[str, Any], purpose: bytes) -> str:
        nonce = os.urandom(_NONCE_BYTES)
        sealed = self._cipher.encrypt(nonce, json.dumps(value).encode(), purpose)
        encoded = base64.urlsafe_b64encode(nonce + sealed).rstrip(b"=").decode("ascii")
        if len(encoded) > _MAX_SEALED:
            raise ConfigurationError("the sealed cookie is larger than a cookie holds")
        return encoded

    def _open(self, sealed: str, purpose: bytes) -> dict[str, Any] | None:
        if not sealed or len(sealed) > _MAX_SEALED:
            return None
        try:
            raw = base64.urlsafe_b64decode(sealed + "=" * (-len(sealed) % 4))
            if len(raw) <= _NONCE_BYTES:
                return None
            plain = self._cipher.decrypt(raw[:_NONCE_BYTES], raw[_NONCE_BYTES:], purpose)
            opened = json.loads(plain)
        except (InvalidTag, ValueError):
            return None
        return opened if isinstance(opened, dict) else None


def _act_as_member(act_as: ActAs | None) -> dict[str, Any] | None:
    if act_as is None:
        return None
    return {"session": act_as.session, "actor": act_as.actor, "ends_at": act_as.ends_at}


def _act_as_of(member: Any, subject: str) -> ActAs | None:
    """The Log in as marker of a sealed session; absent in a session sealed before it existed."""
    if member is None:
        return None
    session, actor, ends_at = member["session"], member["actor"], member["ends_at"]
    if not isinstance(session, str) or not isinstance(actor, str) or type(ends_at) is not int:
        raise ValueError("the Log in as marker is malformed")
    return ActAs(session=session, subject=subject, actor=actor, ends_at=ends_at)
