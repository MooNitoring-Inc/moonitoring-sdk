"""What the application tells the client about itself."""

from __future__ import annotations

import dataclasses

from .environment import Environment, Issuer
from .secret import Secret

DEFAULT_SCOPES = ("openid", "profile", "email")


@dataclasses.dataclass(frozen=True)
class ClientConfig:
    """The configuration of a client: the application's registration and the issuer.

    Production is the default; stage is chosen with ``environment=Environment.STAGE``::

        ClientConfig("my-app", redirect_uri="https://my-app.example/auth/callback")
        ClientConfig("my-desktop-app", environment=Environment.STAGE)

    ``client_secret`` is for a web app's server only, never for an app that runs on the person's computer or in their
    browser. ``headers`` go with every call to the issuer, such as the one an app adds to pass the Identity-Aware
    Proxy in front of stage.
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

    @property
    def resolved_issuer(self) -> Issuer:
        """The issuer: the one given, else the environment's."""
        return self.issuer if self.issuer is not None else self.environment.issuer
