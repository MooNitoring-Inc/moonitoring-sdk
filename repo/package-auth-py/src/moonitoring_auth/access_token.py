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
    """Whether ``token`` is written like a JWT: exactly three parts separated by dots, none empty. Another is not this
    issuer's to read."""
    parts = token.expose().split(".")
    return len(parts) == 3 and all(parts)


def verify_organization_token(
    token: Secret, alg: str, key: Any, expected: Expected, organization: str | None
) -> dict[str, Any]:
    """The claims of an Organization access token, once checked: the issuer's signature, ``iss``, ``exp`` and ``nbf``
    with the clock tolerance, ``aud`` ``organization`` (alone), ``client_id`` this client, ``sub`` a non-empty string,
    and ``org`` a string equal to the answer's ``active_organization``, or absent with none. A member is present when
    its name is in the claims, whatever its value (``"org": null`` is not an absent ``org``). Raises
    :class:`AccessTokenError`."""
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
    if "org" in claims:
        same_organization = isinstance(claims["org"], str) and claims["org"] == organization
    else:
        same_organization = organization is None
    if (
        claims.get("aud") not in (AUDIENCE, [AUDIENCE])
        or claims.get("client_id") != expected.client_id
        or not same_organization
        or not isinstance(subject, str)
        or not subject
    ):
        raise AccessTokenError()
    return claims


def verify_person_token(token: Secret, alg: str, key: Any, expected: Expected, organization: str | None) -> str:
    """The subject of a person's own Organization token (:func:`verify_organization_token`), which carries neither
    ``act`` nor ``sid``: the issuer writes them only in a Log in as session's token."""
    claims = verify_organization_token(token, alg, key, expected, organization)
    if "act" in claims or "sid" in claims:
        raise AccessTokenError()
    subject: str = claims["sub"]
    return subject
