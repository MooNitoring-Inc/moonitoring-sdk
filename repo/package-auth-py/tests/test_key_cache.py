"""The issuer's keys survive a failing keys endpoint: the shared scenarios of testdata/key-cache.json, sync and
async, one fetch at a time, the pause after failures, and a web session that keeps the rotated refresh token."""

from __future__ import annotations

import asyncio
import json
import threading
from typing import Any

import httpx
import pytest

from conftest import ACCESS_TOKENS, ISSUER_JWK, NEW_JWK, SUBJECT, TESTDATA, Fake
from moonitoring_auth import (
    AccessTokenError,
    AsyncClient,
    CallbackParams,
    Client,
    ConfigurationError,
    IdTokenError,
    IdTokenReason,
    KeysUnavailableError,
    RotatedRefreshToken,
    Secret,
    WebSession,
)
from moonitoring_auth.keys import FIRST_PAUSE, MAX_PAUSE, JwksCache

SCENARIOS: list[dict[str, Any]] = json.loads((TESTDATA / "key-cache.json").read_text(encoding="utf-8"))["scenarios"]
IDS = [scenario["name"] for scenario in SCENARIOS]


def config_of(fake: Fake, scenario: dict[str, Any]) -> dict[str, Any]:
    config: dict[str, Any] = {}
    if scenario.get("no_id_token"):
        fake.access_token_case = ACCESS_TOKENS["cases"][0]
        config["scopes"] = ()
    if scenario["cache"] == "stale":
        config["keys_max_age"] = 0.0
    if scenario.get("max_stale") == "zero":
        config["keys_max_stale"] = 0.0
    return config


def outcome_of(error: BaseException | None) -> str:
    if error is None:
        return "verified"
    if isinstance(error, KeysUnavailableError):
        assert "refresh-" not in str(error) and "refresh-" not in repr(error.refresh_token)
        return "keys_unavailable"
    if isinstance(error, IdTokenError) and error.reason is IdTokenReason.UNKNOWN_KEY:
        return "unknown_key"
    if isinstance(error, AccessTokenError):
        return "unknown_key"
    raise error


class Run:
    """What the scenario's refreshes or verifications did."""

    def __init__(self) -> None:
        self.outcomes: list[str] = []
        self.calls: list[int] = []
        self.rotated: list[bool] = []

    def record(self, fake: Fake, error: BaseException | None, sent: Secret | None) -> None:
        self.outcomes.append(outcome_of(error))
        kept = error.refresh_token if isinstance(error, KeysUnavailableError) else None
        self.rotated.append(kept is not None and kept.value != sent)
        self.calls.append(fake.keys_calls)
        fake.keys_calls = 0

    def check(self, fake: Fake, scenario: dict[str, Any]) -> None:
        expect = scenario["expect"]
        assert set(self.outcomes) == {expect["result"]}, scenario["name"]
        assert self.calls[0] == expect["keys_calls"], scenario["name"]
        assert sum(self.calls[1:]) == expect.get("keys_calls_after", 0), scenario["name"]
        if scenario.get("path", "refresh") == "refresh":
            assert (fake.token_calls > 0) is expect["grant_sent"], scenario["name"]
            assert self.rotated[0] is expect.get("refresh_token_in_error", False), scenario["name"]


def arrange(fake: Fake, scenario: dict[str, Any]) -> None:
    fake.keys_endpoint, fake.token_key = scenario["keys_endpoint"], scenario["token_key"]
    fake.keys_calls = fake.token_calls = 0


@pytest.mark.parametrize("scenario", SCENARIOS, ids=IDS)
def test_every_key_cache_scenario(fake: Fake, scenario: dict[str, Any]) -> None:
    client = Client.discover(
        fake.config(**config_of(fake, scenario)), http_client=httpx.Client(transport=fake.transport())
    )
    sent: Secret | None = Secret("refresh-0")
    if scenario["cache"] != "empty":
        request = client.authorization_request()
        sent = client.finish_sign_in(
            request.pending, CallbackParams.from_query(fake.authorize(request.url))
        ).refresh_token
    arrange(fake, scenario)
    held = Secret(fake.make_id_token(None) or "")
    run = Run()
    for _ in range(scenario.get("times", 1)):
        error: BaseException | None = None
        try:
            if scenario.get("path") == "verify":
                assert client.verify_id_token(held).subject == SUBJECT
            else:
                assert sent is not None
                tokens = client.refresh(sent)
                assert tokens.subject == SUBJECT
                sent = tokens.refresh_token
        except Exception as raised:
            error = raised
        run.record(fake, error, sent)
    run.check(fake, scenario)


@pytest.mark.parametrize("scenario", SCENARIOS, ids=IDS)
async def test_every_key_cache_scenario_async(fake: Fake, scenario: dict[str, Any]) -> None:
    http = httpx.AsyncClient(transport=fake.transport())
    async with await AsyncClient.discover(fake.config(**config_of(fake, scenario)), http_client=http) as client:
        sent: Secret | None = Secret("refresh-0")
        if scenario["cache"] != "empty":
            request = client.authorization_request()
            callback = CallbackParams.from_query(fake.authorize(request.url))
            sent = (await client.finish_sign_in(request.pending, callback)).refresh_token
        arrange(fake, scenario)
        held = Secret(fake.make_id_token(None) or "")
        run = Run()
        for _ in range(scenario.get("times", 1)):
            error: BaseException | None = None
            try:
                if scenario.get("path") == "verify":
                    assert (await client.verify_id_token(held)).subject == SUBJECT
                else:
                    assert sent is not None
                    tokens = await client.refresh(sent)
                    sent = tokens.refresh_token
            except Exception as raised:
                error = raised
            run.record(fake, error, sent)
        run.check(fake, scenario)
    await http.aclose()


def test_a_sign_in_whose_keys_are_unavailable_gives_the_refresh_token_to_revoke(fake: Fake) -> None:
    client = fake.client(keys_max_age=0.0)
    request = client.authorization_request()
    client.finish_sign_in(request.pending, CallbackParams.from_query(fake.authorize(request.url)))
    fake.keys_endpoint, fake.token_key = "503", "new-key"
    other = client.authorization_request()
    with pytest.raises(KeysUnavailableError) as unavailable:
        client.finish_sign_in(other.pending, CallbackParams.from_query(fake.authorize(other.url)))
    rotated = unavailable.value.refresh_token
    assert rotated is not None and rotated.value.expose() == "refresh-0"
    client.revoke(rotated.value)
    assert fake.revoked == ["refresh-0"]


def test_a_session_keeps_the_rotated_refresh_token_and_renews_later(fake: Fake) -> None:
    client = fake.client(keys_max_age=0.0)
    request = client.authorization_request()
    session = WebSession.from_sign_in(
        client.finish_sign_in(request.pending, CallbackParams.from_query(fake.authorize(request.url)))
    )
    assert session.refresh_token is not None and not session.needs_refresh()
    fake.keys_endpoint, fake.token_key = "503", "new-key"
    with pytest.raises(KeysUnavailableError) as unavailable:
        client.refresh(session.refresh_token)
    rotated = unavailable.value.refresh_token
    assert rotated is not None and not hasattr(unavailable.value, "tokens")
    assert "refresh-1" not in repr(rotated) and "refresh-1" not in str(unavailable.value)
    kept = session.keep_rotated_refresh_token(rotated)
    assert kept.refresh_token == rotated.value and kept.needs_refresh()
    assert kept.access_token == session.access_token and kept.subject == SUBJECT
    with pytest.raises(ConfigurationError):
        session.keep_rotated_refresh_token(session)  # type: ignore[arg-type]
    fake.keys_endpoint = "ok"
    assert kept.refresh_token is not None
    renewed = kept.refreshed(client.refresh(kept.refresh_token))
    assert renewed.refresh_token is not None and renewed.refresh_token.expose() == "refresh-2"
    assert not renewed.needs_refresh()


def test_two_parallel_fetches_are_one(fake: Fake) -> None:
    client = fake.client()
    token = Secret(fake.make_id_token(None) or "")
    fake.keys_delay = 0.2
    results: list[str] = []

    def verify() -> None:
        results.append(client.verify_id_token(token).subject)

    threads = [threading.Thread(target=verify) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results == [SUBJECT, SUBJECT] and fake.keys_calls == 1


async def test_two_parallel_async_fetches_are_one(fake: Fake) -> None:
    async def slow(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/jwks":
            await asyncio.sleep(0.1)
        return fake.handle(request)

    http = httpx.AsyncClient(transport=httpx.MockTransport(slow))
    async with await AsyncClient.discover(fake.config(), http_client=http) as client:
        token = Secret(fake.make_id_token(None) or "")
        claims = await asyncio.gather(client.verify_id_token(token), client.verify_id_token(token))
        assert [claim.subject for claim in claims] == [SUBJECT, SUBJECT] and fake.keys_calls == 1
    await http.aclose()


@pytest.mark.parametrize(("timeout", "cached"), [(30.0, 2.0), (0.5, 0.5)])
def test_a_fetch_with_keys_cached_waits_at_most_two_seconds(fake: Fake, timeout: float, cached: float) -> None:
    client = fake.client(keys_max_age=0.0, timeout=timeout)
    request = client.authorization_request()
    tokens = client.finish_sign_in(request.pending, CallbackParams.from_query(fake.authorize(request.url)))
    assert tokens.refresh_token is not None
    client.refresh(tokens.refresh_token)
    first, later = fake.keys_timeouts
    assert first != cached and later == cached


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_the_pause_after_failures_grows_and_a_success_resets_it() -> None:
    clock = Clock()
    cache = JwksCache(max_age=0.0, max_stale=86400.0, clock=clock)
    cache.store({"keys": []}, cache.begin())
    pauses = []
    for _ in range(7):
        cache.failed(RuntimeError("down"))
        start = clock.now
        while not cache.needs_fetch():
            clock.now += 1.0
        pauses.append(clock.now - start)
    assert pauses == [
        FIRST_PAUSE,
        2 * FIRST_PAUSE,
        4 * FIRST_PAUSE,
        8 * FIRST_PAUSE,
        16 * FIRST_PAUSE,
        MAX_PAUSE,
        MAX_PAUSE,
    ]
    cache.store({"keys": []}, cache.begin())
    cache.failed(RuntimeError("down"))
    assert not cache.needs_fetch()
    clock.now += FIRST_PAUSE
    assert cache.needs_fetch()


def test_with_no_keys_cached_a_failure_never_pauses_the_fetch() -> None:
    cache = JwksCache(max_age=600.0, max_stale=86400.0, clock=Clock())
    for _ in range(3):
        cache.failed(RuntimeError("down"))
        assert cache.needs_fetch()


def test_an_older_fetch_never_replaces_the_set() -> None:
    cache = JwksCache(max_age=600.0, max_stale=86400.0, clock=Clock())
    older, newer = cache.begin(), cache.begin()
    cache.store({"keys": [NEW_JWK]}, newer)
    cache.store({"keys": [ISSUER_JWK]}, older)
    assert cache.find("issuer-key", "ES256") is None and cache.find("new-key", "ES256") is not None
    assert cache.failure is None


def test_rotated_refresh_token_is_redacted() -> None:
    assert repr(RotatedRefreshToken(Secret("refresh-9"))) == "RotatedRefreshToken(redacted)"


@pytest.mark.parametrize("name", ["keys_max_age", "keys_max_stale"])
@pytest.mark.parametrize("seconds", [-1.0, float("nan"), float("inf")])
def test_the_key_ages_are_numbers_of_seconds(fake: Fake, name: str, seconds: float) -> None:
    with pytest.raises(ConfigurationError):
        fake.client(**{name: seconds})
    assert fake.gates == []
