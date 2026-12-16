"""The native sign-in: the loopback listener and a browser that follows the fake issuer's redirect."""

from __future__ import annotations

import socket
import threading
from urllib.parse import parse_qs, urlsplit

import pytest

from conftest import SUBJECT, Fake
from moonitoring_auth import ConfigurationError, LoopbackListener, TimedOutError, sign_in_with_browser


def get(url: str) -> str:
    parts = urlsplit(url)
    with socket.create_connection((parts.hostname or "", parts.port or 80)) as connection:
        target = parts.path + (f"?{parts.query}" if parts.query else "")
        connection.sendall(f"GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode())
        return connection.recv(4096).decode()


def test_a_native_app_signs_in_and_ignores_forged_answers(fake: Fake) -> None:
    client = fake.client()
    seen: list[str] = []
    visits: list[threading.Thread] = []

    def browser(url: str) -> bool:
        answer = fake.authorize(url)
        redirect = parse_qs(urlsplit(url).query)["redirect_uri"][0]

        def visit() -> None:
            seen.append(get(f"{redirect}?code=stolen&state=forged"))
            seen.append(get(redirect.replace("/callback", "/elsewhere")))
            seen.append(get(f"{redirect}?{answer}"))

        visits.append(threading.Thread(target=visit))
        visits[0].start()
        return True

    tokens = sign_in_with_browser(client, open_browser=browser, timeout=20)
    # The sign-in ends as soon as the listener has the answer, before the browser has read the page it got back.
    visits[0].join(timeout=10)
    assert tokens.id_token_claims is not None and tokens.id_token_claims.subject == SUBJECT
    assert seen[0].startswith("HTTP/1.1 400")
    assert seen[1].startswith("HTTP/1.1 404")
    assert seen[2].startswith("HTTP/1.1 200")


def test_a_native_sign_in_gives_up_after_its_timeout(fake: Fake) -> None:
    with pytest.raises(TimedOutError):
        sign_in_with_browser(fake.client(), open_browser=lambda url: True, timeout=0.2)


@pytest.mark.parametrize("path", ["", "callback", "//", "/a//b", "/..", "/a b"])
def test_only_plain_loopback_paths_are_accepted(path: str) -> None:
    with pytest.raises(ConfigurationError):
        LoopbackListener(path)
