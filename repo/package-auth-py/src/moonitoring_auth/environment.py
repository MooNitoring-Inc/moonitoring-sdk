"""Which MooNitoring the client talks to: production unless stage is chosen on purpose."""

from __future__ import annotations

import enum
import ipaddress
from urllib.parse import urlsplit

from .errors import ConfigurationError

_PRODUCTION_ISSUER = "https://access.moonitoring.com"
_STAGE_ISSUER = "https://stage-access.moonitoring.com"


class Environment(enum.Enum):
    """A MooNitoring environment. **Production is the default**; stage is used only when it is named."""

    PRODUCTION = "production"
    STAGE = "stage"

    @property
    def issuer(self) -> Issuer:
        """The issuer of this environment."""
        return Issuer(_PRODUCTION_ISSUER if self is Environment.PRODUCTION else _STAGE_ISSUER)


def is_loopback(url: str) -> bool:
    """Whether ``url`` names this computer."""
    host = urlsplit(url).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class Issuer:
    """The identifier of an authorization server, compared exactly with ``iss`` everywhere.

    It must be ``https``, or ``http`` on a loopback address for a server on your own computer.
    """

    __slots__ = ("_id",)

    def __init__(self, issuer: str) -> None:
        parts = urlsplit(issuer)
        if not parts.scheme or not parts.netloc:
            raise ConfigurationError("the issuer is not an absolute URL")
        if parts.query or parts.fragment:
            raise ConfigurationError("the issuer has a query or a fragment")
        if parts.username or parts.password:
            raise ConfigurationError("the issuer carries credentials")
        if not (parts.scheme == "https" or (parts.scheme == "http" and is_loopback(issuer))):
            raise ConfigurationError("the issuer must use https (or http on a loopback address)")
        self._id = issuer

    @classmethod
    def production(cls) -> Issuer:
        """Production's issuer, the default."""
        return Environment.PRODUCTION.issuer

    @classmethod
    def stage(cls) -> Issuer:
        """Stage's issuer, for MooNitoring's testers only."""
        return Environment.STAGE.issuer

    @property
    def value(self) -> str:
        """The identifier exactly as written."""
        return self._id

    @property
    def is_loopback(self) -> bool:
        """Whether the issuer runs on this computer, where plain ``http`` endpoints are accepted."""
        return is_loopback(self._id)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Issuer) and other._id == self._id

    def __hash__(self) -> int:
        return hash(self._id)

    def __repr__(self) -> str:
        return f"Issuer({self._id!r})"
