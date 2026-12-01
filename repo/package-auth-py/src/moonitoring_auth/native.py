"""The sign-in of a native app (RFC 8252): the system browser, and a one-shot listener on ``127.0.0.1``."""

from __future__ import annotations

import re
import socket
import time
import webbrowser
from collections.abc import Callable
from urllib.parse import parse_qs, urlsplit

from .authorization import AuthorizationOptions, CallbackParams
from .client import Client
from .errors import BrowserError, ConfigurationError, ListenerError, TimedOutError
from .secret import Secret
from .tokens import Tokens

_MAX_REQUEST_BYTES = 8 * 1024
_READ_TIMEOUT = 10.0
_PATH = re.compile(r"^/$|^(/[A-Za-z0-9._-]+)+$")
_PAGE_SIGNED_IN = "You can close this window and go back to the app."
_PAGE_FAILED = "The sign-in did not complete. You can close this window and go back to the app."
_PAGE_NOT_AWAITED = "This is not the sign-in the app is waiting for."


class LoopbackListener:
    """A listener on ``127.0.0.1`` on a port the operating system picks. It takes exactly one answer: the request on
    its path that carries the awaited ``state``; anything else is refused and the wait goes on."""

    def __init__(self, path: str = "/callback", done_page: str | None = None) -> None:
        if not _PATH.match(path) or any(part in {".", ".."} for part in path.split("/")):
            raise ConfigurationError("the loopback path is not a plain absolute path")
        self._path = path
        self._done = done_page
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self._socket.bind(("127.0.0.1", 0))
            self._socket.listen(8)
        except OSError as error:
            self._socket.close()
            raise ListenerError(str(error)) from error
        port = self._socket.getsockname()[1]
        self.redirect_uri = f"http://127.0.0.1:{port}{'' if path == '/' else path}"

    def receive(self, state: Secret, timeout: float) -> CallbackParams:
        """Waits for the request that carries ``state`` and returns its parameters; the listener then closes."""
        deadline = time.monotonic() + timeout
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimedOutError(f"the sign-in did not complete within {timeout} seconds")
                self._socket.settimeout(remaining)
                try:
                    connection, _ = self._socket.accept()
                except TimeoutError:
                    continue
                except OSError as error:
                    raise ListenerError(str(error)) from error
                with connection:
                    answer = self._answer(connection, state)
                if answer is not None:
                    return answer
        finally:
            self._socket.close()

    def _answer(self, connection: socket.socket, state: Secret) -> CallbackParams | None:
        connection.settimeout(_READ_TIMEOUT)
        target = _read_target(connection)
        if target is None:
            _respond(connection, 400, "Bad Request", _PAGE_NOT_AWAITED)
            return None
        parts = urlsplit(target)
        if parts.path != self._path:
            _respond(connection, 404, "Not Found", _PAGE_NOT_AWAITED)
            return None
        sent = parse_qs(parts.query, keep_blank_values=True).get("state", [])
        if len(sent) != 1 or not state.matches(sent[0]):
            _respond(connection, 400, "Bad Request", _PAGE_NOT_AWAITED)
            return None
        params = CallbackParams.from_query(parts.query)
        if self._done is not None:
            _send(
                connection,
                f"HTTP/1.1 303 See Other\r\nLocation: {self._done}\r\nContent-Length: 0\r\n"
                "Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
            )
        else:
            _respond(connection, 200, "OK", _PAGE_SIGNED_IN if params.code is not None else _PAGE_FAILED)
        return params


def sign_in_with_browser(
    client: Client,
    *,
    path: str = "/callback",
    timeout: float = 600.0,
    done_page: str | None = None,
    open_browser: Callable[[str], object] | None = None,
    options: AuthorizationOptions | None = None,
) -> Tokens:
    """Signs a person in from a native app: listens on ``127.0.0.1``, opens the system browser at the authorization
    endpoint with PKCE, ``state`` and ``nonce``, takes only the answer with that ``state``, checks it and exchanges
    the code. The app never sees the password. Waits at most ``timeout`` seconds (ten minutes by default)."""
    listener = LoopbackListener(path, done_page)
    base = options or AuthorizationOptions()
    request = client.authorization_request(
        AuthorizationOptions(
            redirect_uri=listener.redirect_uri,
            scopes=base.scopes,
            prompt=base.prompt,
            login_hint=base.login_hint,
            params=base.params,
        )
    )
    opener = open_browser or webbrowser.open
    try:
        if opener(request.url) is False:
            raise BrowserError("the system browser could not be opened")
    except BrowserError:
        raise
    except Exception as error:
        raise BrowserError(type(error).__name__) from error
    callback = listener.receive(request.pending.state, timeout)
    return client.finish_sign_in(request.pending, callback)


def _read_target(connection: socket.socket) -> str | None:
    buffer = b""
    try:
        while b"\r\n\r\n" not in buffer:
            if len(buffer) > _MAX_REQUEST_BYTES:
                return None
            chunk = connection.recv(1024)
            if not chunk:
                return None
            buffer += chunk
    except OSError:
        return None
    line = buffer.split(b"\r\n", 1)[0].decode("latin-1")
    parts = line.split(" ")
    if len(parts) != 3 or parts[0] != "GET" or not parts[2].startswith("HTTP/1.") or not parts[1].startswith("/"):
        return None
    return parts[1]


def _respond(connection: socket.socket, status: int, reason: str, message: str) -> None:
    body = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Sign-in</title>'
        "<style>body{font-family:system-ui,sans-serif;margin:4rem auto;max-width:32rem;padding:0 1rem}</style>"
        f"</head><body><p>{message}</p></body></html>"
    )
    _send(
        connection,
        f"HTTP/1.1 {status} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {len(body)}\r\n"
        "Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\n"
        "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\nConnection: close\r\n\r\n" + body,
    )


def _send(connection: socket.socket, response: str) -> None:
    try:
        connection.sendall(response.encode("utf-8"))
    except OSError:
        return  # A browser that went away is no error of ours.
