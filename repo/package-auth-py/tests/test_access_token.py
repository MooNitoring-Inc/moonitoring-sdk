"""A sign-in without an ID token (Organization access only): the subject from a verified access token, the web
session built on it, and the app's own data in the sealed session."""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from conftest import ACCESS_TOKENS, ORGANIZATION, OTHER_ORGANIZATION, SESSION, SUBJECT, Fake
from moonitoring_auth import (
    AccessTokenError,
    ActAsError,
    ActAsReason,
    AsyncClient,
    AuthorizationOptions,
    CallbackParams,
    Client,
    ClientConfig,
    ConfigurationError,
    CookieSealer,
    DiscoveryError,
    IdTokenError,
    IdTokenReason,
    Issuer,
    KeysUnavailableError,
    StatusError,
    Tokens,
    WebSession,
)

CASES: list[dict[str, Any]] = ACCESS_TOKENS["cases"]
ACT_AS_CASES: list[dict[str, Any]] = ACCESS_TOKENS["act_as_cases"]
IDS = [case["name"] for case in CASES]
OPAQUE = next(case for case in CASES if case["expect"] == "unverified")


def organization_only(fake: Fake) -> Client:
    return fake.client(scopes=())


def signed_in(fake: Fake, client: Client) -> Tokens:
    request = client.authorization_request()
    return client.finish_sign_in(request.pending, CallbackParams.from_query(fake.authorize(request.url)))


def check(case: dict[str, Any], run: Any) -> Tokens | None:
    if case["expect"] == "invalid":
        with pytest.raises(AccessTokenError) as refused:
            run()
        assert "person-1" not in str(refused.value)
        return None
    tokens: Tokens = run()
    assert tokens.subject == (case["subject"] if case["expect"] == "subject" else None), case["name"]
    assert tokens.id_token_claims is None and tokens.act_as is None
    return tokens


def test_a_sign_in_with_no_scopes_writes_neither_scope_nor_nonce(fake: Fake) -> None:
    request = organization_only(fake).authorization_request()
    query = parse_qs(urlsplit(request.url).query)
    assert "scope" not in query and "nonce" not in query
    assert request.pending.nonce is None


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_the_code_exchange_reads_every_shared_access_token(fake: Fake, case: dict[str, Any]) -> None:
    client = organization_only(fake)
    fake.access_token_case = case
    check(case, lambda: signed_in(fake, client))


@pytest.mark.parametrize("case", CASES, ids=IDS)
@pytest.mark.parametrize("renewal", ["refresh", "switch"])
def test_a_renewal_reads_every_shared_access_token(fake: Fake, case: dict[str, Any], renewal: str) -> None:
    client = organization_only(fake)
    fake.access_token_case = CASES[0]
    tokens = signed_in(fake, client)
    refresh_token = tokens.refresh_token
    assert refresh_token is not None and tokens.subject == SUBJECT
    fake.access_token_case = case
    if renewal == "refresh":
        check(case, lambda: client.refresh(refresh_token))
    else:
        check(case, lambda: client.switch_organization(refresh_token, OTHER_ORGANIZATION))


@pytest.mark.parametrize("case", ACT_AS_CASES, ids=[case["name"] for case in ACT_AS_CASES])
def test_a_log_in_as_sign_in_reads_every_shared_session_token(fake: Fake, case: dict[str, Any]) -> None:
    client = fake.client(act_as_endpoint="https://console.example/act-as/authorize")
    fake.act_as_case = case
    request = client.authorization_request(AuthorizationOptions(act_as_session=SESSION))
    callback = CallbackParams.from_query(fake.authorize_act_as(request.url))
    if case["expect"] == "invalid":
        with pytest.raises(ActAsError) as refused:
            client.finish_sign_in(request.pending, callback)
        assert refused.value.reason is ActAsReason.INVALID_TOKEN
        return
    tokens = client.finish_sign_in(request.pending, callback)
    assert tokens.act_as is not None and tokens.act_as.actor == case["actor"]
    assert tokens.subject == SUBJECT and tokens.active_organization == case["active_organization"]


@pytest.mark.parametrize("case", [CASES[0], CASES[3], OPAQUE], ids=[IDS[0], IDS[3], OPAQUE["name"]])
async def test_the_async_client_reads_the_shared_access_tokens(fake: Fake, case: dict[str, Any]) -> None:
    http = httpx.AsyncClient(transport=fake.transport())
    async with await AsyncClient.discover(fake.config(scopes=()), http_client=http) as client:
        fake.access_token_case = case
        request = client.authorization_request()
        callback = CallbackParams.from_query(fake.authorize(request.url))
        if case["expect"] == "invalid":
            with pytest.raises(AccessTokenError):
                await client.finish_sign_in(request.pending, callback)
        else:
            tokens = await client.finish_sign_in(request.pending, callback)
            assert tokens.subject == case.get("subject")
    await http.aclose()


def test_a_sign_in_that_sent_a_nonce_still_needs_its_id_token(fake: Fake) -> None:
    fake.access_token_case = CASES[0]
    with pytest.raises(IdTokenError) as refused:
        signed_in(fake, fake.client())
    assert refused.value.reason is IdTokenReason.MISSING


def test_the_keys_failing_is_not_a_refused_token(fake: Fake) -> None:
    client = organization_only(fake)
    fake.access_token_case, fake.jwks_down = CASES[0], True
    with pytest.raises(KeysUnavailableError) as refused:
        signed_in(fake, client)
    assert isinstance(refused.value.__cause__, StatusError) and refused.value.refresh_token is None
    assert fake.token_calls == 0


@pytest.mark.parametrize(
    ("organization", "mode", "accepted"),
    [
        (None, "good", True),
        (None, "org_without_active_organization", False),
        (ORGANIZATION, "active_organization_without_org", False),
    ],
)
def test_the_org_rule_of_a_log_in_as_session(fake: Fake, organization: str | None, mode: str, accepted: bool) -> None:
    client = fake.client(act_as_endpoint="https://console.example/act-as/authorize")
    fake.organization, fake.act_as_token = organization, mode
    request = client.authorization_request(AuthorizationOptions(act_as_session=SESSION))
    callback = CallbackParams.from_query(fake.authorize_act_as(request.url))
    if accepted:
        tokens = client.finish_sign_in(request.pending, callback)
        assert tokens.active_organization is None and tokens.subject == SUBJECT
        assert WebSession.from_sign_in(tokens).active_organization is None
    else:
        with pytest.raises(ActAsError) as refused:
            client.finish_sign_in(request.pending, callback)
        assert refused.value.reason is ActAsReason.INVALID_TOKEN


def test_a_web_session_from_the_access_token_and_its_renewal(fake: Fake) -> None:
    client = organization_only(fake)
    fake.access_token_case = CASES[0]
    session = WebSession.from_sign_in(signed_in(fake, client))
    assert (session.subject, session.name, session.email) == (SUBJECT, None, None)
    assert session.active_organization == ORGANIZATION and session.refresh_token is not None
    renewed = session.refreshed(client.refresh(session.refresh_token))
    assert renewed.subject == SUBJECT and renewed.refresh_token is not None
    fake.access_token_case = {**CASES[0], "claims": {"sub": "person-2"}}
    with pytest.raises(IdTokenError) as refused:
        renewed.refreshed(client.refresh(renewed.refresh_token))
    assert refused.value.reason is IdTokenReason.SUBJECT_MISMATCH


def test_a_sign_in_with_nothing_verified_makes_no_session(fake: Fake) -> None:
    client = organization_only(fake)
    fake.access_token_case = OPAQUE
    tokens = signed_in(fake, client)
    assert tokens.subject is None
    with pytest.raises(IdTokenError) as refused:
        WebSession.from_sign_in(tokens)
    assert refused.value.reason is IdTokenReason.MISSING


def test_the_app_data_is_sealed_kept_and_never_shown(fake: Fake) -> None:
    client = fake.client()
    sealer = CookieSealer(bytes(range(32)))
    session = WebSession.from_sign_in(signed_in(fake, client)).with_app_data({"sign_in": "s-42", "farms": (1, 2)})
    assert session.app_data == {"sign_in": "s-42", "farms": [1, 2]}
    assert "s-42" not in repr(session)
    restored = sealer.open_session(sealer.seal_session(session))
    assert restored is not None and restored.app_data == session.app_data
    assert restored.refresh_token is not None
    renewed = restored.refreshed(client.refresh(restored.refresh_token))
    assert renewed.app_data == session.app_data
    assert renewed.with_app_data(None).app_data is None
    for bad in [object(), float("nan"), {1, 2}]:
        with pytest.raises(ConfigurationError) as refused:
            session.with_app_data(bad)
        assert "nan" not in str(refused.value)
    with pytest.raises(ConfigurationError):
        sealer.seal_session(session.with_app_data("x" * 4000))


def test_a_dev_issuer_is_reached_on_the_loopback_only() -> None:
    document = {
        "issuer": "http://127.0.0.1:8100",
        "authorization_endpoint": "http://127.0.0.1:8100/authorize",
        "token_endpoint": "http://host.docker.internal:8100/token",
        "authorization_response_iss_parameter_supported": True,
    }
    with pytest.raises(DiscoveryError):
        Client.from_metadata(ClientConfig("app", issuer=Issuer("http://127.0.0.1:8100")), document)
    with pytest.raises(ConfigurationError):
        Issuer("http://host.docker.internal:8100")


def test_a_renewal_that_names_nobody_is_refused_when_the_access_token_named_the_person(fake: Fake) -> None:
    client = organization_only(fake)
    sealer = CookieSealer(bytes(range(32)))
    fake.access_token_case = CASES[0]
    session = WebSession.from_sign_in(signed_in(fake, client))
    assert session.subject_from_access_token
    restored = sealer.open_session(sealer.seal_session(session))
    assert restored is not None and restored.subject_from_access_token and restored.refresh_token is not None
    fake.access_token_case = OPAQUE
    with pytest.raises(IdTokenError) as refused:
        restored.refreshed(client.refresh(restored.refresh_token))
    assert refused.value.reason is IdTokenReason.SUBJECT_MISMATCH


def test_a_renewal_that_names_nobody_is_kept_when_the_id_token_named_the_person(fake: Fake) -> None:
    client = fake.client()
    session = WebSession.from_sign_in(signed_in(fake, client))
    assert not session.subject_from_access_token and session.refresh_token is not None
    fake.access_token_case = OPAQUE
    renewed = session.refreshed(client.refresh(session.refresh_token))
    assert renewed.subject == SUBJECT and not renewed.subject_from_access_token
