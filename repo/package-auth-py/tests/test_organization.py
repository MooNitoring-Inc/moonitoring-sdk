"""The active Organization and its switch, the header source, and metadata given by the application."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from conftest import ISSUER, ORGANIZATION, OTHER_ORGANIZATION, SUBJECT, Fake
from moonitoring_auth import (
    CallbackParams,
    Client,
    ConfigurationError,
    CookieSealer,
    DiscoveryError,
    OAuthError,
    OAuthErrorKind,
    Secret,
    Tokens,
    WebSession,
)


def signed_in(fake: Fake, client: Client) -> Tokens:
    request = client.authorization_request()
    return client.finish_sign_in(request.pending, CallbackParams.from_query(fake.authorize(request.url)))


def test_the_tokens_name_the_active_organization_and_a_switch_changes_it(fake: Fake) -> None:
    client = fake.client()
    tokens = signed_in(fake, client)
    assert tokens.active_organization == ORGANIZATION
    assert tokens.refresh_token is not None
    switched = client.switch_organization(tokens.refresh_token, OTHER_ORGANIZATION)
    assert switched.active_organization == OTHER_ORGANIZATION
    assert switched.id_token_claims is not None and switched.id_token_claims.subject == SUBJECT
    assert switched.refresh_token is not None
    kept = client.refresh(switched.refresh_token)
    assert kept.active_organization == OTHER_ORGANIZATION
    assert kept.refresh_token is not None
    again = client.refresh(kept.refresh_token, params={"organization_id": ORGANIZATION})
    assert again.active_organization == ORGANIZATION


def test_a_refused_switch_is_typed_and_keeps_the_session(fake: Fake) -> None:
    client = fake.client()
    session = WebSession.from_sign_in(signed_in(fake, client))
    assert session.refresh_token is not None
    fake.refuse_switch = True
    with pytest.raises(OAuthError) as refused:
        client.switch_organization(session.refresh_token, OTHER_ORGANIZATION)
    error = refused.value
    assert error.kind is OAuthErrorKind.ORGANIZATION_NOT_ADMITTED and error.status == 403
    assert error.refusal == "blocked" and error.reason == "Only insurance brokers"
    assert "refresh-0" not in str(error)
    assert session.active_organization == ORGANIZATION
    assert client.refresh(session.refresh_token).active_organization == ORGANIZATION


@pytest.mark.parametrize("organization", ["", "not-a-uuid", ORGANIZATION.replace("-", "x"), ORGANIZATION + "0"])
def test_an_organization_id_that_is_not_a_uuid_is_never_sent(fake: Fake, organization: str) -> None:
    client = fake.client()
    with pytest.raises(ConfigurationError):
        client.switch_organization(Secret("refresh-0"), organization)
    assert fake.token_calls == 0


def test_a_web_session_follows_the_latest_organization(fake: Fake) -> None:
    client = fake.client()
    sealer = CookieSealer(bytes(range(32)))
    session = WebSession.from_sign_in(signed_in(fake, client))
    assert session.active_organization == ORGANIZATION and session.act_as is None
    assert not session.has_ended()
    assert session.refresh_token is not None
    switched = session.refreshed(client.switch_organization(session.refresh_token, OTHER_ORGANIZATION))
    restored = sealer.open_session(sealer.seal_session(switched))
    assert restored is not None and restored.active_organization == OTHER_ORGANIZATION
    revocation = restored.revocation()
    assert revocation is not None and revocation[1] == "refresh_token"
    client.revoke(*revocation)
    assert fake.revoked == ["refresh-1"] and fake.hints == ["refresh_token"]


def test_the_header_source_is_called_before_every_call(fake: Fake) -> None:
    calls: list[int] = []

    def source() -> dict[str, str]:
        calls.append(len(calls))
        return {"X-Gate": f"gate-{len(calls)}"}

    client = fake.client(headers=(("x-gate", Secret("static")), ("x-other", Secret("kept"))), header_source=source)
    tokens = signed_in(fake, client)
    client.userinfo(tokens.access_token, SUBJECT)
    assert tokens.refresh_token is not None
    client.revoke(tokens.refresh_token)
    paths = [path for path, _ in fake.gates]
    assert paths == ["/.well-known/openid-configuration", "/token", "/jwks", "/userinfo", "/revoke"]
    assert [gate for _, gate in fake.gates] == [f"gate-{n}" for n in range(1, 6)]


def test_an_error_of_the_header_source_reaches_the_caller(fake: Fake) -> None:
    class GateDown(Exception):
        pass

    def source() -> dict[str, str]:
        raise GateDown("no credential")

    with pytest.raises(GateDown):
        fake.client(header_source=source)


def test_a_sync_client_refuses_an_awaitable_header_source(fake: Fake) -> None:
    async def source() -> dict[str, str]:
        return {"x-gate": "never"}

    with pytest.raises(ConfigurationError):
        fake.client(header_source=source)
    with pytest.raises(ConfigurationError):
        fake.client(header_source=lambda: ["x-gate"])
    assert fake.gates == []


def test_given_metadata_is_used_without_discovery(fake: Fake) -> None:
    http = httpx.Client(transport=fake.transport())
    client = Client.from_metadata(fake.config(), fake.metadata(), http_client=http)
    assert client.metadata.issuer == ISSUER
    assert signed_in(fake, client).active_organization == ORGANIZATION
    assert "/.well-known/openid-configuration" not in [path for path, _ in fake.gates]


@pytest.mark.parametrize(
    "change",
    [
        {"issuer": "https://evil.example"},
        {"token_endpoint": "http://id.example/token"},
        {"code_challenge_methods_supported": ["plain"]},
    ],
)
def test_given_metadata_is_checked_like_a_discovered_document(fake: Fake, change: dict[str, Any]) -> None:
    http = httpx.Client(transport=fake.transport())
    with pytest.raises(DiscoveryError):
        Client.from_metadata(fake.config(), {**fake.metadata(), **change}, http_client=http)
    assert fake.gates == []
