"""Verifying an Organization access token: the subject of a sign-in that has no ID token, and the base of a Log in as
session's token."""

from __future__ import annotations

from typing import Any

import jwt

from .errors import AccessTokenError
from .id_token import Expected
from .secret import Secret

#: The audience of an Organization access token.
AUDIENCE = "organization"


def is_jwt(token: Secret) -> bool:
    """Whether ``token`` is written like a JWT: three parts separated by dots. Another is not this issuer's to read."""
    return token.expose().count(".") == 2


def verify_organization_token(
    token: Secret, alg: str, key: Any, expected: Expected, organization: str | None
) -> dict[str, Any]:
    """The claims of an Organization access token, once checked: the issuer's signature, ``iss``, ``exp`` and ``nbf``
    with the clock tolerance, ``aud`` ``organization`` (alone), ``client_id`` this client, ``sub`` a non-empty string,
    and ``org`` the answer's ``active_organization`` (both absent being equal). Raises :class:`AccessTokenError`."""
    try:
        claims: dict[str, Any] = jwt.decode(
            token.expose(),
            key,
            algorithms=[alg],
            issuer=expected.issuer,
            leeway=expected.clock_skew,
            options={"verify_aud": False, "require": ["exp", "iss", "sub"]},
        )
    except jwt.InvalidTokenError as error:
        raise AccessTokenError() from error
    subject = claims.get("sub")
    if (
        claims.get("aud") not in (AUDIENCE, [AUDIENCE])
        or claims.get("client_id") != expected.client_id
        or claims.get("org") != organization
        or not isinstance(subject, str)
        or not subject
    ):
        raise AccessTokenError()
    return claims
