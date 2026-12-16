"""Verifying an ID token (OpenID Connect Core, section 3.1.3.7), and choosing its key in the issuer's key set."""

from __future__ import annotations

import base64
import dataclasses
import json
from typing import Any

import jwt

from .errors import IdTokenError, IdTokenReason
from .secret import Secret
from .tokens import IdTokenClaims

#: Accepted when the issuer names no algorithm: never ``none``, never a shared secret.
DEFAULT_ALGORITHMS = ("ES256", "RS256", "EdDSA")
_ASYMMETRIC = frozenset({"ES256", "ES384", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "EdDSA"})
_FAMILY = {"EC": ("ES256", "ES384"), "RSA": ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512"), "OKP": ("EdDSA",)}


@dataclasses.dataclass(frozen=True)
class Expected:
    """What a token is checked against. ``nonce`` is ``None`` for a token from a refresh."""

    issuer: str
    client_id: str
    nonce: Secret | None
    algorithms: tuple[str, ...]
    clock_skew: int


def read_header(token: Secret, announced: tuple[str, ...]) -> tuple[str, str | None]:
    """The token's ``alg`` and ``kid``, refused unless ``alg`` is asymmetric and announced by the issuer."""
    try:
        encoded = token.expose().split(".")[0]
        header = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
    except (ValueError, IndexError) as error:
        raise IdTokenError(IdTokenReason.MALFORMED) from error
    if not isinstance(header, dict) or not isinstance(header.get("alg"), str):
        raise IdTokenError(IdTokenReason.MALFORMED)
    alg = header["alg"]
    allowed = announced or DEFAULT_ALGORITHMS
    if alg not in _ASYMMETRIC or alg not in allowed:
        raise IdTokenError(IdTokenReason.UNSUPPORTED_ALGORITHM)
    kid = header.get("kid")
    return alg, kid if isinstance(kid, str) else None


def select(keys: list[dict[str, Any]], kid: str | None, alg: str) -> Any | None:
    """The key of ``kid`` that fits ``alg``; without a ``kid``, the only key that fits."""

    def fits(jwk: dict[str, Any]) -> bool:
        return (
            alg in _FAMILY.get(str(jwk.get("kty")), ())
            and jwk.get("use", "sig") == "sig"
            and jwk.get("alg", alg) == alg
        )

    if kid is not None:
        candidates = [jwk for jwk in keys if jwk.get("kid") == kid]
    else:
        candidates = [jwk for jwk in keys if fits(jwk)]
    if len(candidates) != 1 or not fits(candidates[0]):
        return None
    try:
        return jwt.PyJWK(candidates[0], algorithm=alg).key
    except jwt.PyJWKError:
        return None


def verify(token: Secret, alg: str, key: Any, expected: Expected) -> IdTokenClaims:
    """Verifies the signature with ``key``, then ``iss``, ``aud``, ``azp``, ``exp``, ``nbf``, ``iat`` and ``nonce``."""
    try:
        claims = jwt.decode(
            token.expose(),
            key,
            algorithms=[alg],
            audience=expected.client_id,
            issuer=expected.issuer,
            leeway=expected.clock_skew,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )
    except jwt.ExpiredSignatureError as error:
        raise IdTokenError(IdTokenReason.EXPIRED) from error
    except jwt.ImmatureSignatureError as error:
        raise IdTokenError(IdTokenReason.NOT_YET_VALID) from error
    except jwt.InvalidAudienceError as error:
        raise IdTokenError(IdTokenReason.AUDIENCE_MISMATCH) from error
    except jwt.InvalidIssuerError as error:
        raise IdTokenError(IdTokenReason.ISSUER_MISMATCH) from error
    except jwt.MissingRequiredClaimError as error:
        raise IdTokenError(IdTokenReason.MISSING_CLAIM) from error
    except jwt.InvalidSignatureError as error:
        raise IdTokenError(IdTokenReason.BAD_SIGNATURE) from error
    except jwt.InvalidAlgorithmError as error:
        raise IdTokenError(IdTokenReason.UNSUPPORTED_ALGORITHM) from error
    except jwt.InvalidTokenError as error:
        raise IdTokenError(IdTokenReason.MALFORMED) from error
    aud = claims["aud"]
    many = isinstance(aud, list) and len(aud) > 1
    if (many or "azp" in claims) and claims.get("azp") != expected.client_id:
        raise IdTokenError(IdTokenReason.AUTHORIZED_PARTY_MISMATCH)
    if expected.nonce is not None:
        nonce = claims.get("nonce")
        if not isinstance(nonce, str):
            raise IdTokenError(IdTokenReason.MISSING_NONCE)
        if not expected.nonce.matches(nonce):
            raise IdTokenError(IdTokenReason.NONCE_MISMATCH)
    return IdTokenClaims.from_claims(claims)
