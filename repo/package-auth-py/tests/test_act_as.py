"""Log in as: the Console launches a session, the app signs in through it, and every bad answer is refused."""

from __future__ import annotations

import base64
import dataclasses
import json
import os
import time
from typing import Any
from urllib.parse import parse_qs, parse_qsl, urlencode, urlsplit

import httpx
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from conftest import ACT_AS_LIFETIME, CONSOLE, ISSUER, ORGANIZATION, SESSION, STAFF, SUBJECT, Fake
from moonitoring_auth import (
    ActAs,
    ActAsError,
    ActAsReason,
    AuthorizationOptions,
    CallbackError,
    CallbackParams,
    CallbackReason,
    Client,
    ClientConfig,
    ConfigurationError,
    CookieSealer,
    Issuer,
    Tokens,
    WebSession,
)

KEY = bytes(range(32))


def act_as_client(fake: Fake) -> Client:
    return fake.client(act_as_endpoint=CONSOLE)


def act_as_sign_in(fake: Fake, rewrite: Any = lambda query: query) -> Tokens:
    client = act_as_client(fake)
    request = client.authorization_request(AuthorizationOptions(act_as_session=SESSION))
    query = rewrite(dict(parse_qsl(fake.authorize_act_as(request.url))))
    return client.finish_sign_in(request.pending, CallbackParams.from_query(urlencode(query)))


def reason_of(fake: Fake) -> ActAsReason:
    with pytest.raises(ActAsError) as refused:
        act_as_sign_in(fake)
    return refused.value.reason


def test_the_launch_sends_the_browser_to_the_console_with_only_what_it_needs(fake: Fake) -> None:
    client = act_as_client(fake)
    options = AuthorizationOptions(
        act_as_session=SESSION, scopes=("openid",), prompt="login", login_hint="a", params=(("ui_locales", "it"),)
    )
    request = client.authorization_request(options)
    assert request.url.startswith(f"{CONSOLE}?")
    query = {key: values[0] for key, values in parse_qs(urlsplit(request.url).query).items()}
    assert set(query) == {
        "response_type",
        "client_id",
        "redirect_uri",
        "code_challenge",
        "code_challenge_method",
        "state",
        "session",
    }
    assert query["session"] == SESSION and query["code_challenge_method"] == "S256"
    assert request.pending.nonce is None and request.pending.act_as_session == SESSION
    assert request.pending.state.matches(query["state"])


def test_a_session_that_is_not_a_uuid_builds_nothing(fake: Fake) -> None:
    client = act_as_client(fake)
    for session in ["", "session", SESSION[:-1], SESSION.replace("-", "_"), f"{SESSION}&x=1"]:
        with pytest.raises(ActAsError) as refused:
            client.authorization_request(AuthorizationOptions(act_as_session=session))
        assert refused.value.reason is ActAsReason.INVALID_SESSION


def test_a_launch_needs_the_configured_console(fake: Fake) -> None:
    with pytest.raises(ConfigurationError):
        fake.client().authorization_request(AuthorizationOptions(act_as_session=SESSION))


@pytest.mark.parametrize("endpoint", ["http://console.example/act-as/authorize", "/act-as/authorize", "console"])
def test_an_unsafe_console_address_is_refused_when_the_client_is_built(fake: Fake, endpoint: str) -> None:
    with pytest.raises(ConfigurationError):
        fake.client(act_as_endpoint=endpoint)
    with pytest.raises(ConfigurationError):
        Client.from_metadata(fake.config(act_as_endpoint=endpoint), fake.metadata())
    assert fake.gates == []


def test_a_loopback_console_is_accepted_only_for_a_loopback_issuer(fake: Fake) -> None:
    local = "http://127.0.0.1:8400"
    document = {"issuer": local, "authorization_endpoint": f"{local}/authorize", "token_endpoint": f"{local}/token"}
    document["authorization_response_iss_parameter_supported"] = True
    config = ClientConfig("app", issuer=Issuer(local), act_as_endpoint="http://127.0.0.1:8401/act-as/authorize")
    with Client.from_metadata(config, document) as client:
        assert client.metadata.issuer == local
    with pytest.raises(ConfigurationError):
        fake.client(act_as_endpoint="http://127.0.0.1:8401/act-as/authorize")


def test_a_log_in_as_sign_in_carries_the_verified_session(fake: Fake) -> None:
    before = int(time.time())
    tokens = act_as_sign_in(fake)
    assert tokens.act_as is not None
    assert (tokens.act_as.session, tokens.act_as.subject, tokens.act_as.actor) == (SESSION, SUBJECT, STAFF)
    assert before + ACT_AS_LIFETIME <= tokens.act_as.ends_at <= int(time.time()) + ACT_AS_LIFETIME
    assert tokens.refresh_token is None and tokens.id_token is None and tokens.id_token_claims is None
    assert tokens.active_organization == ORGANIZATION
    assert tokens.access_token.expose() not in repr(tokens)


def test_the_console_sends_no_iss_but_a_wrong_one_is_refused(fake: Fake) -> None:
    assert fake.iss_supported
    with pytest.raises(CallbackError) as refused:
        act_as_sign_in(fake, lambda query: {**query, "iss": "https://evil.example"})
    assert refused.value.reason is CallbackReason.ISSUER_MISMATCH
    assert act_as_sign_in(fake, lambda query: {**query, "iss": ISSUER}).act_as is not None


@pytest.mark.parametrize(
    "mode",
    [
        "wrong_sid",
        "no_act",
        "no_actor",
        "wrong_client",
        "wrong_issuer",
        "wrong_aud",
        "two_audiences",
        "wrong_org",
        "expired",
        "other_key",
    ],
)
def test_a_bad_session_token_is_refused(fake: Fake, mode: str) -> None:
    fake.act_as_token = mode
    assert reason_of(fake) is ActAsReason.INVALID_TOKEN


def test_an_audience_of_one_member_is_accepted(fake: Fake) -> None:
    fake.act_as_token = "audience_list"
    assert act_as_sign_in(fake).act_as is not None


def test_a_session_token_for_an_organization_the_answer_does_not_name_is_refused(fake: Fake) -> None:
    fake.organization = "farm-1"
    assert reason_of(fake) is ActAsReason.INVALID_TOKEN


def test_an_answer_without_the_session_is_refused(fake: Fake) -> None:
    fake.act_as_token = "no_act_as"
    assert reason_of(fake) is ActAsReason.MISSING


def test_an_answer_for_another_session_is_refused(fake: Fake) -> None:
    fake.act_as_token = "other_session"
    assert reason_of(fake) is ActAsReason.SESSION_MISMATCH


def test_a_persons_sign_in_answered_with_a_session_is_refused(fake: Fake) -> None:
    fake.person_act_as = True
    client = fake.client()
    request = client.authorization_request()
    with pytest.raises(ActAsError) as refused:
        client.finish_sign_in(request.pending, CallbackParams.from_query(fake.authorize(request.url)))
    assert refused.value.reason is ActAsReason.UNEXPECTED


def test_a_log_in_as_web_session_ends_and_is_never_renewed(fake: Fake) -> None:
    client = act_as_client(fake)
    sealer = CookieSealer(KEY)
    request = client.authorization_request(AuthorizationOptions(act_as_session=SESSION))
    opened = sealer.open_sign_in(sealer.seal_sign_in(request.pending, "/herd"))
    assert opened is not None and opened[0].act_as_session == SESSION and opened[0].nonce is None
    callback = CallbackParams.from_query(fake.authorize_act_as(request.url))
    tokens = client.finish_sign_in(opened[0], callback)
    session = WebSession.from_sign_in(tokens)
    assert tokens.act_as is not None and session.act_as == tokens.act_as
    assert (session.subject, session.name, session.email, session.refresh_token) == (SUBJECT, None, None, None)
    assert session.expires_at == tokens.act_as.ends_at
    assert session.active_organization == ORGANIZATION
    assert not session.has_ended()

    restored = sealer.open_session(sealer.seal_session(session))
    assert restored is not None and restored.act_as == session.act_as
    assert restored.active_organization == ORGANIZATION and restored.subject == SUBJECT
    with pytest.raises(ActAsError) as refused:
        restored.refreshed(tokens)
    assert refused.value.reason is ActAsReason.ENDED
    ended = dataclasses.replace(restored, act_as=ActAs(SESSION, SUBJECT, STAFF, int(time.time()) - 1))
    assert ended.has_ended()

    revocation = restored.revocation()
    assert revocation is not None and revocation == (tokens.access_token, "access_token")
    client.revoke(*revocation)
    assert fake.revoked == [tokens.access_token.expose()] and fake.hints == ["access_token"]


def test_a_session_that_does_not_say_where_its_person_came_from_does_not_open(fake: Fake) -> None:
    def seal_like_before(value: dict[str, Any], purpose: bytes) -> str:
        nonce = os.urandom(12)
        sealed = AESGCM(KEY).encrypt(nonce, json.dumps(value).encode(), purpose)
        return base64.urlsafe_b64encode(nonce + sealed).rstrip(b"=").decode()

    sealer = CookieSealer(KEY)
    old_session = {
        "access_token": "a",
        "refresh_token": "r",
        "expires_at": None,
        "subject": SUBJECT,
        "name": "A Person",
        "email": None,
    }
    assert sealer.open_session(seal_like_before(old_session, b"moonitoring-auth-session-v1")) is None
    old_session["subject_from_access_token"] = False
    opened = sealer.open_session(seal_like_before(old_session, b"moonitoring-auth-session-v1"))
    assert opened is not None and opened.subject == SUBJECT
    assert opened.active_organization is None and opened.act_as is None and opened.app_data is None
    assert not opened.subject_from_access_token
    old_sign_in = {"state": "s", "nonce": "n", "verifier": "v", "redirect_uri": "https://app.example/cb"}
    old_sign_in |= {"return_to": "/herd", "started_at": int(time.time())}
    sign_in = sealer.open_sign_in(seal_like_before(old_sign_in, b"moonitoring-auth-sign-in-v1"))
    assert sign_in is not None and sign_in[0].act_as_session is None and sign_in[1] == "/herd"
    broken = {**old_session, "act_as": {"session": SESSION}}
    assert sealer.open_session(seal_like_before(broken, b"moonitoring-auth-session-v1")) is None


def test_the_session_expiry_is_the_earlier_of_the_token_and_the_session(fake: Fake) -> None:
    tokens = act_as_sign_in(fake)
    assert tokens.act_as is not None
    earlier = dataclasses.replace(tokens, expires_at=float(tokens.act_as.ends_at - 100))
    assert WebSession.from_sign_in(earlier).expires_at == tokens.act_as.ends_at - 100
    assert WebSession.from_sign_in(dataclasses.replace(tokens, expires_at=None)).expires_at == tokens.act_as.ends_at


def test_a_log_in_as_sign_in_works_with_given_metadata(fake: Fake) -> None:
    http = httpx.Client(transport=fake.transport())
    client = Client.from_metadata(fake.config(act_as_endpoint=CONSOLE), fake.metadata(), http_client=http)
    request = client.authorization_request(AuthorizationOptions(act_as_session=SESSION))
    tokens = client.finish_sign_in(request.pending, CallbackParams.from_query(fake.authorize_act_as(request.url)))
    assert tokens.act_as is not None and tokens.act_as.actor == STAFF


def test_a_renewal_answered_with_a_session_is_refused(fake: Fake) -> None:
    client = act_as_client(fake)
    request = client.authorization_request()
    tokens = client.finish_sign_in(request.pending, CallbackParams.from_query(fake.authorize(request.url)))
    assert tokens.refresh_token is not None
    fake.person_act_as = True
    with pytest.raises(ActAsError) as refused:
        client.refresh(tokens.refresh_token)
    assert refused.value.reason is ActAsReason.UNEXPECTED
