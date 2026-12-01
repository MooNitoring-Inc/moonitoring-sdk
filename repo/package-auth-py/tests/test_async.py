"""The asynchronous client does the same."""

from __future__ import annotations

import httpx
import pytest

from conftest import SUBJECT, Fake
from moonitoring_auth import AsyncClient, CallbackError, CallbackParams, CallbackReason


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
