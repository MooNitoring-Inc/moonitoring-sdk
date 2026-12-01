"""A whole sign-in against the fake issuer, and what the client then does with the tokens."""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from conftest import CLIENT_SECRET, ISSUER, SUBJECT, Fake
from moonitoring_auth import (
    AuthorizationOptions,
    CallbackParams,
    Client,
    ClientConfig,
    ConfigurationError,
    DiscoveryError,
    Environment,
    IdTokenError,
    IdTokenReason,
    Issuer,
    OAuthError,
    Secret,
    Tokens,
)


def signed_in(fake: Fake, client: Client) -> Tokens:
    request = client.authorization_request()
    callback = CallbackParams.from_query(fake.authorize(request.url))
    return client.finish_sign_in(request.pending, callback)


def test_a_public_client_signs_in_and_gets_verified_claims(fake: Fake) -> None:
    client = fake.client()
    tokens = signed_in(fake, client)
    assert tokens.id_token_claims is not None
    assert tokens.id_token_claims.subject == SUBJECT
    assert tokens.id_token_claims.email == "person@example.com"
    assert tokens.refresh_token is not None and tokens.refresh_token.expose() == "refresh-0"
    assert "access-for" not in repr(tokens)
    assert not fake.basic_auth_seen


def test_the_request_carries_pkce_state_nonce_and_scopes(fake: Fake) -> None:
    client = fake.client()
    request = client.authorization_request(AuthorizationOptions(prompt="login", params=(("ui_locales", "it"),)))
    query = {key: values[0] for key, values in parse_qs(urlsplit(request.url).query).items()}
    assert query["scope"] == "openid profile email"
    assert query["code_challenge_method"] == "S256"
    assert query["prompt"] == "login" and query["ui_locales"] == "it"
    assert request.pending.state.matches(query["state"])
    assert request.pending.nonce is not None and request.pending.nonce.matches(query["nonce"])
    assert request.pending.verifier.expose() not in request.url
    assert query["state"] not in repr(request.pending)
    with pytest.raises(ConfigurationError):
        client.authorization_request(AuthorizationOptions(params=(("state", "mine"),)))


def test_a_confidential_client_authenticates_with_its_secret(fake: Fake) -> None:
    fake.require_secret = True
    signed_in(fake, fake.client(client_secret=Secret(CLIENT_SECRET)))
    assert fake.basic_auth_seen


def test_discovery_falls_back_to_the_oauth_metadata(fake: Fake) -> None:
    fake.openid_document = False
    assert fake.client().metadata.issuer == ISSUER


def test_a_document_that_names_another_issuer_is_refused(fake: Fake) -> None:
    fake.metadata_issuer = "https://evil.example"
    with pytest.raises(DiscoveryError):
        fake.client()


def test_a_refresh_rotates_the_refresh_token(fake: Fake) -> None:
    client = fake.client()
    tokens = signed_in(fake, client)
    assert tokens.refresh_token is not None
    renewed = client.refresh(tokens.refresh_token)
    assert renewed.refresh_token is not None and renewed.refresh_token.expose() == "refresh-1"
    assert renewed.id_token_claims is not None
    with pytest.raises(OAuthError) as refused:
        client.refresh(tokens.refresh_token)
    assert refused.value.error == "invalid_grant"


def test_revocation_and_userinfo(fake: Fake) -> None:
    client = fake.client()
    tokens = signed_in(fake, client)
    assert client.userinfo(tokens.access_token, SUBJECT).name == "A Person"
    assert tokens.refresh_token is not None
    client.revoke(tokens.refresh_token)
    assert fake.revoked == ["refresh-0"]


def test_userinfo_about_another_person_is_refused(fake: Fake) -> None:
    client = fake.client()
    tokens = signed_in(fake, client)
    fake.userinfo_subject = "person-2"
    with pytest.raises(IdTokenError) as refused:
        client.userinfo(tokens.access_token, SUBJECT)
    assert refused.value.reason is IdTokenReason.SUBJECT_MISMATCH


def test_an_extra_header_reaches_the_issuer(fake: Fake) -> None:
    fake.client(headers=(("x-gate", Secret("pass")),))
    assert fake.gate_header == "pass"


def test_production_is_the_issuer_unless_stage_is_chosen() -> None:
    assert ClientConfig("app").resolved_issuer == Issuer.production()
    assert ClientConfig("app").resolved_issuer.value == "https://access.moonitoring.com"
    stage = ClientConfig("app", environment=Environment.STAGE).resolved_issuer
    assert stage.value == "https://stage-access.moonitoring.com"


@pytest.mark.parametrize("issuer", ["http://id.example", "https://id.example/?a=b", "https://u:p@id.example", "x"])
def test_an_unsafe_custom_issuer_is_refused(issuer: str) -> None:
    with pytest.raises(ConfigurationError):
        Issuer(issuer)


def test_plain_http_endpoints_of_a_remote_issuer_are_refused(fake: Fake) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        document = fake.metadata()
        document["token_endpoint"] = "http://id.example/token"
        return httpx.Response(200, json=document)

    with pytest.raises(DiscoveryError):
        Client.discover(fake.config(), http_client=httpx.Client(transport=httpx.MockTransport(handler)))
