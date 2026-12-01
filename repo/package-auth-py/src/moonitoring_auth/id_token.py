"""Verifying an ID token (OpenID Connect Core, section 3.1.3.7), and the cache of the issuer's keys."""

from __future__ import annotations

import base64
import dataclasses
import json
import threading
import time
from typing import Any

import jwt

from .errors import IdTokenError, IdTokenReason
from .secret import Secret
from .tokens import IdTokenClaims

#: Accepted when the issuer names no algorithm: never ``none``, never a shared secret.
DEFAULT_ALGORITHMS = ("ES256", "RS256", "EdDSA")
_ASYMMETRIC = frozenset({"ES256", "ES384", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "EdDSA"})
_FAMILY = {"EC": ("ES256", "ES384"), "RSA": ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512"), "OKP": ("EdDSA",)}

#: How long the keys are used before they are fetched again.
FRESH_FOR = 600.0
#: The shortest time between two fetches caused by an unknown key.
MIN_REFETCH = 30.0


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


class JwksCache:
    """The issuer's public keys, kept for :data:`FRESH_FOR` seconds. Safe to share between threads."""

    def __init__(self) -> None:
        self._keys: list[dict[str, Any]] | None = None
        self._at = 0.0
        self._lock = threading.Lock()

    def lookup(self, kid: str | None, alg: str) -> tuple[Any | None, bool]:
        """The key for ``kid`` and ``alg`` from the cache, and whether a fetch may be tried when there is none."""
        with self._lock:
            keys, age = self._keys, time.monotonic() - self._at
        if keys is None or age >= FRESH_FOR:
            return None, True
        return select(keys, kid, alg), age >= MIN_REFETCH

    def store(self, document: Any) -> None:
        keys = document.get("keys") if isinstance(document, dict) else None
        if not isinstance(keys, list):
            raise IdTokenError(IdTokenReason.UNKNOWN_KEY)
        with self._lock:
            self._keys = [key for key in keys if isinstance(key, dict)]
            self._at = time.monotonic()

    def select_fetched(self, kid: str | None, alg: str) -> Any:
        with self._lock:
            keys = self._keys or []
        key = select(keys, kid, alg)
        if key is None:
            raise IdTokenError(IdTokenReason.UNKNOWN_KEY)
        return key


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
