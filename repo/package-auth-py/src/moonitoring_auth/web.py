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
from .errors import ConfigurationError, IdTokenError, IdTokenReason
from .secret import Secret
from .tokens import Tokens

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
    """A signed-in person's session on a web app's server. Immutable; never shown by ``repr``."""

    access_token: Secret
    refresh_token: Secret | None
    expires_at: float | None
    subject: str
    name: str | None
    email: str | None

    @classmethod
    def from_sign_in(cls, tokens: Tokens) -> WebSession:
        """The session of a finished sign-in, whose tokens carry a verified ID token."""
        claims = tokens.id_token_claims
        if claims is None:
            raise IdTokenError(IdTokenReason.MISSING)
        return cls(
            tokens.access_token, tokens.refresh_token, tokens.expires_at, claims.subject, claims.name, claims.email
        )

    def refreshed(self, tokens: Tokens) -> WebSession:
        """The same person with the tokens of a refresh; refused when its ID token names another person."""
        if tokens.id_token_claims is not None and tokens.id_token_claims.subject != self.subject:
            raise IdTokenError(IdTokenReason.SUBJECT_MISMATCH)
        return dataclasses.replace(
            self,
            access_token=tokens.access_token,
            refresh_token=tokens.refresh_token or self.refresh_token,
            expires_at=tokens.expires_at,
        )

    def needs_refresh(self, margin: float = 60.0) -> bool:
        return self.expires_at is not None and time.time() + margin >= self.expires_at

    def __repr__(self) -> str:
        return f"WebSession(expires_at={self.expires_at!r})"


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
            nonce = opened.get("nonce")
            pending = PendingAuthorization(
                Secret(opened["state"]),
                Secret(nonce) if nonce else None,
                Secret(opened["verifier"]),
                opened["redirect_uri"],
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
            },
            _SESSION,
        )

    def open_session(self, sealed: str) -> WebSession | None:
        opened = self._open(sealed, _SESSION)
        if opened is None:
            return None
        try:
            refresh = opened.get("refresh_token")
            return WebSession(
                Secret(opened["access_token"]),
                Secret(refresh) if refresh else None,
                opened.get("expires_at"),
                opened["subject"],
                opened.get("name"),
                opened.get("email"),
            )
        except (KeyError, TypeError):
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
