"""Log in as: the checks of a session the Console launched, of the answer, and of the session's access token."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

import jwt

from .authorization import PendingAuthorization
from .config import ClientConfig
from .environment import is_loopback
from .errors import ActAsError, ActAsReason, ConfigurationError
from .id_token import Expected
from .secret import Secret
from .tokens import ActAs, Tokens

_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def looks_like_uuid(value: object) -> bool:
    """Whether ``value`` is written like a UUID: 36 characters, hexadecimal with dashes at 8, 13, 18 and 23."""
    return isinstance(value, str) and _UUID.fullmatch(value) is not None


def check_config(config: ClientConfig) -> None:
    """Refuses an ``act_as_endpoint`` that is not an absolute https address (or http on a loopback address, for a
    loopback issuer)."""
    endpoint = config.act_as_endpoint
    if endpoint is None:
        return
    parts = urlsplit(endpoint)
    if not parts.scheme or not parts.netloc:
        raise ConfigurationError("the act-as endpoint is not an absolute URL")
    loopback = parts.scheme == "http" and config.resolved_issuer.is_loopback and is_loopback(endpoint)
    if not (parts.scheme == "https" or loopback):
        raise ConfigurationError("the act-as endpoint must use https (or http on a loopback address)")


def announced_session(pending: PendingAuthorization, tokens: Tokens) -> str | None:
    """The Log in as session of a sign-in, once the answer is checked against it: an answer for a person's sign-in must
    carry no ``act_as``, one for a Log in as sign-in the same session."""
    announced = tokens.extra.get("act_as")
    if pending.act_as_session is None:
        if announced is not None:
            raise ActAsError(ActAsReason.UNEXPECTED)
        return None
    if not isinstance(announced, dict):
        raise ActAsError(ActAsReason.MISSING)
    if announced.get("session") != pending.act_as_session:
        raise ActAsError(ActAsReason.SESSION_MISMATCH)
    return pending.act_as_session


def verify_access_token(token: Secret, alg: str, key: Any, expected: Expected, session: str) -> ActAs:
    """Verifies the access token of a Log in as session: the issuer's signature, ``iss``, ``exp`` and ``nbf``, ``sid``
    the session, ``client_id`` this client, ``sub`` and ``act.sub``. There is no audience to check."""
    try:
        claims = jwt.decode(
            token.expose(),
            key,
            algorithms=[alg],
            issuer=expected.issuer,
            leeway=expected.clock_skew,
            options={"verify_aud": False, "require": ["exp", "iss", "sub"]},
        )
    except jwt.InvalidTokenError as error:
        raise ActAsError(ActAsReason.INVALID_TOKEN) from error
    act = claims.get("act")
    actor = act.get("sub") if isinstance(act, dict) else None
    subject = claims.get("sub")
    if (
        claims.get("sid") != session
        or claims.get("client_id") != expected.client_id
        or not isinstance(subject, str)
        or not subject
        or not isinstance(actor, str)
        or not actor
    ):
        raise ActAsError(ActAsReason.INVALID_TOKEN)
    # The library has already read ``exp`` as a number.
    return ActAs(session=session, subject=subject, actor=actor, ends_at=int(claims["exp"]))
