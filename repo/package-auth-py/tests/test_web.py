"""The sign-in of a web app's server: sealed cookies around the same flow."""

from __future__ import annotations

import base64

import pytest

from conftest import SUBJECT, Fake
from moonitoring_auth import CallbackParams, ConfigurationError, CookieSealer, WebSession, safe_return_to


def test_a_web_server_signs_in_keeps_the_session_sealed_and_refreshes_it(fake: Fake) -> None:
    client = fake.client()
    sealer = CookieSealer(bytes(range(32)))
    request = client.authorization_request()
    sign_in_cookie = sealer.seal_sign_in(request.pending, "//evil.example")
    answer = fake.authorize(request.url)

    opened = sealer.open_sign_in(sign_in_cookie)
    assert opened is not None
    pending, return_to = opened
    assert return_to == "/"
    tokens = client.finish_sign_in(pending, CallbackParams.from_query(answer))
    session = WebSession.from_sign_in(tokens)
    cookie = sealer.seal_session(session)
    assert "access-for" not in cookie
    assert sealer.open_sign_in(cookie) is None

    restored = sealer.open_session(cookie)
    assert restored is not None and restored.subject == SUBJECT
    assert restored.needs_refresh(3600) and not restored.needs_refresh(60)
    assert restored.refresh_token is not None
    renewed = restored.refreshed(client.refresh(restored.refresh_token))
    assert renewed.refresh_token is not None and renewed.refresh_token.expose() == "refresh-1"
    assert "refresh-1" not in repr(renewed)


def test_a_changed_or_foreign_cookie_does_not_open(fake: Fake) -> None:
    sealer = CookieSealer(bytes(32))
    request = fake.client().authorization_request()
    sealed = sealer.seal_sign_in(request.pending, "/herd")
    raw = bytearray(base64.urlsafe_b64decode(sealed + "=" * (-len(sealed) % 4)))
    raw[-1] ^= 1
    assert sealer.open_sign_in(base64.urlsafe_b64encode(bytes(raw)).decode().rstrip("=")) is None
    assert CookieSealer(bytes([1] * 32)).open_sign_in(sealed) is None
    for junk in ["", "x", "not base64 !", "A" * 4000]:
        assert sealer.open_sign_in(junk) is None
    with pytest.raises(ConfigurationError):
        CookieSealer(bytes(16))


@pytest.mark.parametrize("good", ["/", "/herd", "/herd?tab=calvings#top"])
def test_paths_of_this_site_are_kept(good: str) -> None:
    assert safe_return_to(good) == good


@pytest.mark.parametrize(
    "bad",
    [
        "//evil.example",
        "/\\evil.example",
        "https://evil.example",
        "javascript:alert(1)",
        "evil",
        "/\tx",
        "/\nx",
        "",
        None,
    ],
)
def test_open_redirects_become_the_home_page(bad: str | None) -> None:
    assert safe_return_to(bad) == "/"
