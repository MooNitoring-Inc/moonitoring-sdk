"""What the application tells the client about itself."""

from __future__ import annotations

import dataclasses
from collections.abc import Awaitable, Callable, Mapping

from .environment import Environment, Issuer
from .secret import Secret

DEFAULT_SCOPES = ("openid", "profile", "email")

#: A function called before every call to the issuer, whose headers are added to that call. It returns them, or (for
#: an :class:`~moonitoring_auth.AsyncClient` only) an awaitable of them.
HeaderSource = Callable[[], Mapping[str, str] | Awaitable[Mapping[str, str]]]


@dataclasses.dataclass(frozen=True)
class ClientConfig:
    """The configuration of a client: the application's registration and the issuer.

    Production is the default; stage is chosen with ``environment=Environment.STAGE``::

        ClientConfig("my-app", redirect_uri="https://my-app.example/auth/callback")
        ClientConfig("my-desktop-app", environment=Environment.STAGE)

    ``client_secret`` is for a web app's server only, never for an app that runs on the person's computer or in their
    browser. ``headers`` go with every call to the issuer, such as the one an app adds to pass a gate in front of it.

    ``header_source`` is called before every call to the issuer (discovery, keys, token, revocation, userinfo); its
    headers are added after ``headers`` and win over one of the same name. It is how an app sends a credential it
    renews, such as ``Proxy-Authorization``. What it raises reaches the caller unchanged.

    ``keys_max_age`` is how long, in seconds, the issuer's keys are used before they are fetched again ahead of a
    grant; a key the client holds still verifies a grant's answer after that when the keys endpoint fails.
    ``keys_max_stale`` is how old the keys may be, in seconds, to verify a token the app holds (``verify_id_token``).

    ``act_as_endpoint`` is the Console's ``/act-as/authorize`` address, for a first-party web app that can be
    launched for Log in as: https, or http on a loopback address for a loopback issuer.
    """

    client_id: str
    client_secret: Secret | None = None
    redirect_uri: str | None = None
    scopes: tuple[str, ...] = DEFAULT_SCOPES
    environment: Environment = Environment.PRODUCTION
    issuer: Issuer | None = None
    timeout: float = 30.0
    clock_skew: int = 60
    headers: tuple[tuple[str, Secret], ...] = ()
    header_source: HeaderSource | None = None
    act_as_endpoint: str | None = None
    keys_max_age: float = 600.0
    keys_max_stale: float = 86400.0

    @property
    def resolved_issuer(self) -> Issuer:
        """The issuer: the one given, else the environment's."""
        return self.issuer if self.issuer is not None else self.environment.issuer
