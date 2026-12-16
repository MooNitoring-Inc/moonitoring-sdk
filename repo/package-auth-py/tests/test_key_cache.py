"""The issuer's keys survive a failing keys endpoint: the shared scenarios of testdata/key-cache.json, sync and
async, and a web session that keeps the rotated refresh token."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from conftest import ACCESS_TOKENS, SUBJECT, TESTDATA, Fake
from moonitoring_auth import (
    AccessTokenError,
    AsyncClient,
    CallbackParams,
    Client,
    ConfigurationError,
    IdTokenError,
    IdTokenReason,
    KeysUnavailableError,
    Secret,
    Tokens,
    WebSession,
)

SCENARIOS: list[dict[str, Any]] = json.loads((TESTDATA / "key-cache.json").read_text(encoding="utf-8"))["scenarios"]
IDS = [scenario["name"] for scenario in SCENARIOS]


def setup(fake: Fake, scenario: dict[str, Any], **config: Any) -> tuple[Any, Secret]:
    """The client in the scenario's cache state, the keys endpoint as the scenario says, and the token to refresh."""
    if scenario.get("no_id_token"):
        fake.access_token_case = ACCESS_TOKENS["cases"][0]
        config["scopes"] = ()
    if scenario["cache"] == "stale":
        config["keys_max_age"] = 0.0
    return config, Secret("refresh-0")


def check(fake: Fake, scenario: dict[str, Any], sent: Secret, run: Any) -> None:
    expect = scenario["expect"]
    if expect["result"] == "verified":
        tokens: Tokens = run()
        assert tokens.subject == SUBJECT
    elif expect["result"] == "unknown_key":
        refusal: type[Exception] = AccessTokenError if scenario.get("no_id_token") else IdTokenError
        with pytest.raises(refusal) as refused:
            run()
        if isinstance(refused.value, IdTokenError):
            assert refused.value.reason is IdTokenReason.UNKNOWN_KEY
    else:
        with pytest.raises(KeysUnavailableError) as unavailable:
            run()
        assert unavailable.value.__cause__ is not None
        kept = unavailable.value.tokens
        if expect["tokens_in_error"]:
            assert kept is not None and kept.refresh_token is not None
            assert kept.refresh_token != sent and kept.subject is None and kept.id_token_claims is None
        else:
            assert kept is None
    assert (fake.token_calls > 0) is expect["grant_sent"], scenario["name"]
    assert fake.keys_calls == expect["keys_calls"], scenario["name"]


def signed_in_once(fake: Fake, client: Client) -> Secret:
    request = client.authorization_request()
    tokens = client.finish_sign_in(request.pending, CallbackParams.from_query(fake.authorize(request.url)))
    assert tokens.refresh_token is not None
    return tokens.refresh_token


@pytest.mark.parametrize("scenario", SCENARIOS, ids=IDS)
def test_every_key_cache_scenario(fake: Fake, scenario: dict[str, Any]) -> None:
    config, sent = setup(fake, scenario)
    client = Client.discover(fake.config(**config), http_client=httpx.Client(transport=fake.transport()))
    if scenario["cache"] != "empty":
        sent = signed_in_once(fake, client)
    fake.keys_endpoint, fake.token_key = scenario["keys_endpoint"], scenario["token_key"]
    fake.keys_calls = fake.token_calls = 0
    check(fake, scenario, sent, lambda: client.refresh(sent))


@pytest.mark.parametrize("scenario", SCENARIOS, ids=IDS)
async def test_every_key_cache_scenario_async(fake: Fake, scenario: dict[str, Any]) -> None:
    config, sent = setup(fake, scenario)
    http = httpx.AsyncClient(transport=fake.transport())
    async with await AsyncClient.discover(fake.config(**config), http_client=http) as client:
        if scenario["cache"] != "empty":
            request = client.authorization_request()
            callback = CallbackParams.from_query(fake.authorize(request.url))
            first = await client.finish_sign_in(request.pending, callback)
            assert first.refresh_token is not None
            sent = first.refresh_token
        fake.keys_endpoint, fake.token_key = scenario["keys_endpoint"], scenario["token_key"]
        fake.keys_calls = fake.token_calls = 0
        expect = scenario["expect"]
        try:
            tokens = await client.refresh(sent)
            outcome, kept = "verified", None
            assert tokens.subject == SUBJECT
        except KeysUnavailableError as error:
            outcome, kept = "keys_unavailable", error.tokens
        except (IdTokenError, AccessTokenError):
            outcome, kept = "unknown_key", None
        assert outcome == expect["result"]
        assert (kept is not None) is expect.get("tokens_in_error", False)
        assert (fake.token_calls > 0) is expect["grant_sent"]
        assert fake.keys_calls == expect["keys_calls"]
    await http.aclose()


def test_a_session_keeps_the_rotated_refresh_token_and_renews_later(fake: Fake) -> None:
    client = fake.client(keys_max_age=0.0)
    request = client.authorization_request()
    tokens = client.finish_sign_in(request.pending, CallbackParams.from_query(fake.authorize(request.url)))
    session = WebSession.from_sign_in(tokens)
    assert session.refresh_token is not None and not session.needs_refresh()
    fake.keys_endpoint, fake.token_key = "503", "new-key"
    with pytest.raises(KeysUnavailableError) as unavailable:
        client.refresh(session.refresh_token)
    rotated = unavailable.value.tokens
    assert rotated is not None and rotated.refresh_token is not None
    kept = session.keep_rotated_refresh_token(rotated)
    assert kept.refresh_token == rotated.refresh_token and kept.needs_refresh()
    assert kept.access_token == session.access_token and kept.subject == SUBJECT
    assert "refresh-1" not in repr(kept)
    fake.keys_endpoint = "ok"
    assert kept.refresh_token is not None
    renewed = kept.refreshed(client.refresh(kept.refresh_token))
    assert renewed.refresh_token is not None and renewed.refresh_token.expose() == "refresh-2"
    assert not renewed.needs_refresh()


def test_a_key_held_verifies_whatever_the_age_with_no_call_after_the_attempt(fake: Fake) -> None:
    client = fake.client(keys_max_age=0.0)
    request = client.authorization_request()
    tokens = client.finish_sign_in(request.pending, CallbackParams.from_query(fake.authorize(request.url)))
    fake.keys_calls, fake.keys_endpoint = 0, "unreachable"
    assert tokens.id_token is not None and client.verify_id_token(tokens.id_token).subject == SUBJECT
    assert fake.keys_calls == 1


def test_verifying_an_id_token_with_no_keys_and_a_failing_endpoint(fake: Fake) -> None:
    client = fake.client()
    token = Secret(fake.make_id_token(None) or "")
    fake.keys_endpoint = "timeout"
    with pytest.raises(KeysUnavailableError) as unavailable:
        client.verify_id_token(token)
    assert unavailable.value.tokens is None and "timeout" in str(unavailable.value).lower()


@pytest.mark.parametrize("age", [-1.0, float("nan"), float("inf")])
def test_the_maximum_age_is_a_number_of_seconds(fake: Fake, age: float) -> None:
    with pytest.raises(ConfigurationError):
        fake.client(keys_max_age=age)
    assert fake.gates == []
