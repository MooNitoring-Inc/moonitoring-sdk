"""The active Organization and its switch, the header source, and metadata given by the application."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from conftest import ISSUER, ORGANIZATION, OTHER_ORGANIZATION, SUBJECT, TESTDATA, Fake
from moonitoring_auth import (
    CallbackParams,
    Client,
    ConfigurationError,
    CookieSealer,
    DiscoveryError,
    OAuthError,
    OAuthErrorKind,
    Secret,
    StatusError,
    Tokens,
    WebSession,
)

IDS: dict[str, Any] = json.loads((TESTDATA / "organization-ids.json").read_text(encoding="utf-8"))
HEADERS: dict[str, Any] = json.loads((TESTDATA / "headers.json").read_text(encoding="utf-8"))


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


@pytest.mark.parametrize("organization", IDS["invalid"])
def test_an_organization_id_that_is_not_a_uuid_is_never_sent(fake: Fake, organization: str) -> None:
    client = fake.client()
    with pytest.raises(ConfigurationError):
        client.switch_organization(Secret("refresh-0"), organization)
    assert fake.token_calls == 0


@pytest.mark.parametrize("organization", IDS["valid"])
def test_a_uuid_in_either_case_is_switched_to(fake: Fake, organization: str) -> None:
    switched = fake.client().switch_organization(Secret("refresh-0"), organization)
    assert switched.active_organization == organization


@pytest.mark.parametrize(
    ("organization", "kept"), [(id, True) for id in IDS["valid"]] + [(id, False) for id in IDS["invalid"]]
)
def test_an_active_organization_that_is_not_a_uuid_is_dropped(fake: Fake, organization: str, kept: bool) -> None:
    fake.organization = organization
    tokens = signed_in(fake, fake.client())
    assert tokens.active_organization == (organization if kept else None)
    assert "active_organization" not in tokens.extra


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


def test_a_source_header_replaces_a_fixed_one_of_the_same_name(fake: Fake) -> None:
    signed_in(fake, fake.client(headers=(("X-Gate", Secret("fixed")),), header_source=lambda: {"x-gate": "source"}))
    # Both would reach the fake joined as "fixed, source".
    assert {gate for _, gate in fake.gates} == {"source"}


@pytest.mark.parametrize("name", HEADERS["refused"])
def test_a_header_the_client_sets_itself_is_refused_fixed_or_from_the_source(fake: Fake, name: str) -> None:
    with pytest.raises(ConfigurationError) as fixed:
        fake.client(headers=((name, Secret("x")),))
    assert "Proxy-Authorization" in str(fixed.value)
    with pytest.raises(ConfigurationError):
        Client.from_metadata(fake.config(headers=((name, Secret("x")),)), fake.metadata())
    with pytest.raises(ConfigurationError) as sourced:
        fake.client(header_source=lambda: {name: "x"})
    assert "Proxy-Authorization" in str(sourced.value)
    assert fake.gates == []


@pytest.mark.parametrize("name", HEADERS["accepted"])
def test_a_gate_header_is_accepted_fixed_or_from_the_source(fake: Fake, name: str) -> None:
    signed_in(fake, fake.client(headers=((name, Secret("fixed")),)))
    signed_in(fake, fake.client(header_source=lambda: {name: "source"}))
    assert len(fake.gates) == 6


def test_a_redirect_is_never_followed_even_by_a_client_that_would(fake: Fake) -> None:
    http = httpx.Client(transport=fake.transport(), follow_redirects=True)
    client = Client.discover(fake.config(), http_client=http)
    fake.redirect_token = True
    with pytest.raises(StatusError) as refused:
        client.refresh(Secret("refresh-0"))
    assert refused.value.status == 302 and not fake.followed


def test_given_metadata_must_announce_the_iss_parameter(fake: Fake) -> None:
    document = {**fake.metadata(), "authorization_response_iss_parameter_supported": False}
    with pytest.raises(DiscoveryError):
        Client.from_metadata(fake.config(), document)
    del document["authorization_response_iss_parameter_supported"]
    with pytest.raises(DiscoveryError):
        Client.from_metadata(fake.config(), document)
    fake.iss_supported = False
    assert not fake.client().metadata.authorization_response_iss_parameter_supported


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
