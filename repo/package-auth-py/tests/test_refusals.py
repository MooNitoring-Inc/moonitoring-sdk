"""Every answer a sign-in must refuse."""

from __future__ import annotations

from collections.abc import Callable
from urllib.parse import parse_qsl, urlencode

import pytest

from conftest import Fake
from moonitoring_auth import (
    AccessDeniedError,
    CallbackError,
    CallbackParams,
    CallbackReason,
    IdTokenError,
    IdTokenReason,
    OAuthError,
    PendingAuthorization,
    Secret,
    Tokens,
)

Rewrite = Callable[[dict[str, str]], dict[str, str]]


def sign_in(fake: Fake, rewrite: Rewrite = lambda query: query) -> Tokens:
    client = fake.client()
    request = client.authorization_request()
    query = rewrite(dict(parse_qsl(fake.authorize(request.url))))
    return client.finish_sign_in(request.pending, CallbackParams.from_query(urlencode(query)))


def callback_reason(fake: Fake, rewrite: Rewrite) -> CallbackReason:
    with pytest.raises(CallbackError) as refused:
        sign_in(fake, rewrite)
    return refused.value.reason


def without(name: str) -> Rewrite:
    return lambda query: {key: value for key, value in query.items() if key != name}


def test_a_bad_state_is_refused(fake: Fake) -> None:
    assert callback_reason(fake, lambda q: {**q, "state": "forged"}) is CallbackReason.STATE_MISMATCH


def test_a_missing_state_is_refused(fake: Fake) -> None:
    assert callback_reason(fake, without("state")) is CallbackReason.MISSING_STATE


def test_an_issuer_mismatch_is_refused(fake: Fake) -> None:
    reason = callback_reason(fake, lambda q: {**q, "iss": "https://evil.example"})
    assert reason is CallbackReason.ISSUER_MISMATCH


def test_a_missing_issuer_is_refused_when_announced(fake: Fake) -> None:
    assert callback_reason(fake, without("iss")) is CallbackReason.MISSING_ISSUER
    fake.iss_supported = False
    assert sign_in(fake, without("iss")).id_token_claims is not None


def test_a_repeated_parameter_is_refused() -> None:
    with pytest.raises(CallbackError) as refused:
        CallbackParams.from_query("code=a&code=b&state=s")
    assert refused.value.reason is CallbackReason.DUPLICATE_PARAMETER


def test_a_denied_sign_in_is_access_denied(fake: Fake) -> None:
    with pytest.raises(AccessDeniedError):
        sign_in(fake, lambda q: {"state": q["state"], "iss": q["iss"], "error": "access_denied"})


def test_a_wrong_verifier_is_refused_by_the_token_endpoint(fake: Fake) -> None:
    client = fake.client()
    request = client.authorization_request()
    callback = CallbackParams.from_query(fake.authorize(request.url))
    pending = request.pending
    forged = PendingAuthorization(pending.state, pending.nonce, Secret("x" * 43), pending.redirect_uri)
    with pytest.raises(OAuthError) as refused:
        client.finish_sign_in(forged, callback)
    assert refused.value.error == "invalid_grant"


@pytest.mark.parametrize(
    ("mode", "reason"),
    [
        ("wrong_nonce", IdTokenReason.NONCE_MISMATCH),
        ("no_nonce", IdTokenReason.MISSING_NONCE),
        ("expired", IdTokenReason.EXPIRED),
        ("not_yet_valid", IdTokenReason.NOT_YET_VALID),
        ("wrong_audience", IdTokenReason.AUDIENCE_MISMATCH),
        ("many_audiences", IdTokenReason.AUTHORIZED_PARTY_MISMATCH),
        ("wrong_issuer", IdTokenReason.ISSUER_MISMATCH),
        ("no_iat", IdTokenReason.MISSING_CLAIM),
        ("other_key", IdTokenReason.BAD_SIGNATURE),
        ("alg_none", IdTokenReason.UNSUPPORTED_ALGORITHM),
        ("shared_secret", IdTokenReason.UNSUPPORTED_ALGORITHM),
        ("none", IdTokenReason.MISSING),
    ],
)
def test_a_bad_id_token_is_refused(fake: Fake, mode: str, reason: IdTokenReason) -> None:
    fake.id_token = mode
    with pytest.raises(IdTokenError) as refused:
        sign_in(fake)
    assert refused.value.reason is reason
