"""Values that must never be shown: tokens, codes, verifiers, ``state``, ``nonce`` and client secrets."""

from __future__ import annotations

import base64
import hmac
import secrets


class Secret:
    """A token or one-time value that must never appear in a log, an error message or a ``repr``.

    ``repr()`` and ``str()`` print only that it is redacted; the value is read with :meth:`expose` at the one place
    it is sent or stored. Python cannot wipe a string from memory, so keep secrets no longer than needed.
    """

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    @classmethod
    def random(cls, size: int = 32) -> Secret:
        """``size`` random bytes in URL-safe base64 without padding: the characters RFC 7636 allows in a verifier."""
        return cls(base64.urlsafe_b64encode(secrets.token_bytes(size)).rstrip(b"=").decode("ascii"))

    def expose(self) -> str:
        """The value itself, to send it or to store it. Never log what this returns."""
        return self._value

    def matches(self, other: str) -> bool:
        """Whether ``other`` is the same value, compared in constant time."""
        return hmac.compare_digest(self._value.encode(), other.encode())

    def __repr__(self) -> str:
        return "Secret(redacted)"

    __str__ = __repr__

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Secret) and self.matches(other._value)

    def __hash__(self) -> int:
        return hash(Secret)
