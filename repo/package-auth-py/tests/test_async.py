"""The asynchronous client does the same."""

from __future__ import annotations

import httpx
import pytest

from conftest import CONSOLE, ORGANIZATION, OTHER_ORGANIZATION, SESSION, STAFF, SUBJECT, Fake
from moonitoring_auth import (
    ActAsError,
    ActAsReason,
    AsyncClient,
    AuthorizationOptions,
    CallbackError,
    CallbackParams,
    CallbackReason,
    ConfigurationError,
    OAuthError,
    OAuthErrorKind,
    Secret,
    StatusError,
    TooManyRequestsError,
)


async def test_an_async_sign_in_refresh_and_refusal(fake: Fake) -> None:
    http = httpx.AsyncClient(transport=fake.transport())
    async with await AsyncClient.discover(fake.config(), http_client=http) as client:
        request = client.authorization_request()
        tokens = await client.finish_sign_in(request.pending, CallbackParams.from_query(fake.authorize(request.url)))
        assert tokens.id_token_claims is not None and tokens.id_token_claims.subject == SUBJECT
        assert tokens.refresh_token is not None
        renewed = await client.refresh(tokens.refresh_token)
        assert renewed.refresh_token is not None and renewed.refresh_token.expose() == "refresh-1"
        assert (await client.userinfo(tokens.access_token, SUBJECT)).subject == SUBJECT
        other = client.authorization_request()
        fake.authorize(other.url)
        with pytest.raises(CallbackError) as refused:
            await client.finish_sign_in(other.pending, CallbackParams.from_query("code=c&state=forged"))
        assert refused.value.reason is CallbackReason.STATE_MISMATCH
    await http.aclose()


async def test_an_async_client_awaits_its_header_source_and_switches_organization(fake: Fake) -> None:
    calls: list[int] = []

    async def source() -> dict[str, str]:
        calls.append(len(calls))
        return {"x-gate": f"gate-{len(calls)}"}

    http = httpx.AsyncClient(transport=fake.transport())
    async with await AsyncClient.discover(fake.config(header_source=source), http_client=http) as client:
        request = client.authorization_request()
        tokens = await client.finish_sign_in(request.pending, CallbackParams.from_query(fake.authorize(request.url)))
        assert tokens.active_organization == ORGANIZATION and tokens.refresh_token is not None
        switched = await client.switch_organization(tokens.refresh_token, OTHER_ORGANIZATION)
        assert switched.active_organization == OTHER_ORGANIZATION
        assert switched.refresh_token is not None
        fake.refuse_switch = True
        with pytest.raises(OAuthError) as refused:
            await client.switch_organization(switched.refresh_token, ORGANIZATION)
        assert refused.value.kind is OAuthErrorKind.ORGANIZATION_NOT_ADMITTED and refused.value.refusal == "blocked"
        with pytest.raises(ConfigurationError):
            await client.switch_organization(switched.refresh_token, "not-a-uuid")
    assert [gate for _, gate in fake.gates] == [f"gate-{n}" for n in range(1, len(fake.gates) + 1)]
    assert len(fake.gates) == 5
    await http.aclose()


async def test_an_async_log_in_as_with_given_metadata(fake: Fake) -> None:
    http = httpx.AsyncClient(transport=fake.transport())
    config = fake.config(act_as_endpoint=CONSOLE, header_source=lambda: {"x-gate": "sync"})
    async with AsyncClient.from_metadata(config, fake.metadata(), http_client=http) as client:
        request = client.authorization_request(AuthorizationOptions(act_as_session=SESSION))
        callback = CallbackParams.from_query(fake.authorize_act_as(request.url))
        tokens = await client.finish_sign_in(request.pending, callback)
        assert tokens.act_as is not None and (tokens.act_as.subject, tokens.act_as.actor) == (SUBJECT, STAFF)
        await client.revoke(tokens.access_token, "access_token")
        fake.act_as_token = "wrong_client"
        other = client.authorization_request(AuthorizationOptions(act_as_session=SESSION))
        with pytest.raises(ActAsError) as refused:
            await client.finish_sign_in(other.pending, CallbackParams.from_query(fake.authorize_act_as(other.url)))
        assert refused.value.reason is ActAsReason.INVALID_TOKEN
    assert fake.hints == ["access_token"]
    assert "/.well-known/openid-configuration" not in [path for path, _ in fake.gates]
    assert {gate for _, gate in fake.gates} == {"sync"}
    await http.aclose()


async def test_an_async_client_reads_too_many_requests(fake: Fake) -> None:
    http = httpx.AsyncClient(transport=fake.transport())
    async with await AsyncClient.discover(fake.config(), http_client=http) as client:
        fake.retry_after = "30"
        with pytest.raises(TooManyRequestsError) as refused:
            await client.refresh(Secret("refresh-0"))
        assert refused.value.retry_after == 30 and refused.value.status == 429
    await http.aclose()


async def test_an_async_client_follows_no_redirect_and_refuses_a_reserved_source_header(fake: Fake) -> None:
    http = httpx.AsyncClient(transport=fake.transport(), follow_redirects=True)
    async with await AsyncClient.discover(fake.config(), http_client=http) as client:
        fake.redirect_token = True
        with pytest.raises(StatusError) as refused:
            await client.refresh(Secret("refresh-0"))
        assert refused.value.status == 302 and not fake.followed
    with pytest.raises(ConfigurationError):
        await AsyncClient.discover(fake.config(header_source=lambda: {"Host": "evil.example"}), http_client=http)
    await http.aclose()
