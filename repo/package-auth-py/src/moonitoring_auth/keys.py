"""The cache of the issuer's keys (JWKS): the last good key set, the fetch attempts, the pause after failures, and
the ticket that lets a caller share a fetch another one is running. Without I/O: the clients fetch."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any

from .errors import InvalidResponseError
from .id_token import select

#: The shortest time between two fetches caused by an unknown key in a token the app holds.
REFETCH_COOLDOWN = 30.0
#: The pause after a failed fetch while keys are cached: doubled at each failure in a row, up to :data:`MAX_PAUSE`.
FIRST_PAUSE = 30.0
MAX_PAUSE = 600.0
#: The longest wait for the keys endpoint while keys are cached (the client's timeout when shorter).
CACHED_FETCH_TIMEOUT = 2.0


class JwksCache:
    """The issuer's keys and the state of their fetches. Safe to share between threads.

    ``max_age``: a set older than this is fetched again before a grant. ``max_stale``: a token the app holds verifies
    with a cached key only while the set is younger than this. A set is replaced only by a fetch that started after the
    one that stored it."""

    def __init__(self, max_age: float, max_stale: float, clock: Callable[[], float] = time.monotonic) -> None:
        self._max_age, self._max_stale, self._clock = max_age, max_stale, clock
        self._keys: list[dict[str, Any]] | None = None
        self._stored_by = 0
        self._fetched_at = 0.0
        self._attempted_at: float | None = None
        self._failure: Exception | None = None
        self._failures_in_a_row = 0
        self._paused_until = 0.0
        self._started = 0
        self._running = False
        self._lock = threading.Lock()

    @property
    def has_keys(self) -> bool:
        with self._lock:
            return self._keys is not None

    @property
    def failure(self) -> Exception | None:
        """Why the last fetch failed; ``None`` when it succeeded, or none was tried."""
        with self._lock:
            return self._failure

    def needs_fetch(self) -> bool:
        """Before a grant: with no key set always; with a set older than ``max_age``, unless fetches are paused."""
        with self._lock:
            if self._keys is None:
                return True
            now = self._clock()
            return now - self._fetched_at >= self._max_age and now >= self._paused_until

    def may_refetch(self) -> bool:
        """For a token the app holds, signed by an unknown key: outside the cooldown and the pause."""
        with self._lock:
            now = self._clock()
            cooled = self._attempted_at is None or now - self._attempted_at >= REFETCH_COOLDOWN
            return cooled and now >= self._paused_until

    def within_stale(self) -> bool:
        """Whether the set is younger than ``max_stale``: a token the app holds may still verify with it."""
        with self._lock:
            return self._keys is not None and self._clock() - self._fetched_at < self._max_stale

    def ticket(self, *, join: bool) -> int:
        """What a caller saw before waiting for the fetch lock. With ``join`` a fetch already running counts as one
        started after it asked, so it waits for that fetch and uses its result."""
        with self._lock:
            return self._started - 1 if join and self._running else self._started

    def attempted_since(self, ticket: int) -> bool:
        """Whether a fetch started after ``ticket`` (and, under the fetch lock, has finished): use its result."""
        with self._lock:
            return self._started > ticket

    def begin(self) -> int:
        """Starts a fetch; its number orders it against the others."""
        with self._lock:
            self._started += 1
            self._running = True
            return self._started

    def finish(self) -> None:
        with self._lock:
            self._running = False

    def store(self, document: Any, attempt: int) -> None:
        """Keeps the set of fetch ``attempt``, unless a later fetch already stored one; refused when the answer is not
        a key set."""
        keys = document.get("keys") if isinstance(document, dict) else None
        if not isinstance(keys, list):
            raise InvalidResponseError("jwks", "the answer is not a key set")
        with self._lock:
            now = self._clock()
            self._attempted_at, self._failure = now, None
            self._failures_in_a_row, self._paused_until = 0, 0.0
            if attempt > self._stored_by:
                self._keys = [key for key in keys if isinstance(key, dict)]
                self._stored_by, self._fetched_at = attempt, now

    def failed(self, error: Exception) -> None:
        """Records a fetch that failed: the last good set stays, and with one cached the fetches pause."""
        with self._lock:
            now = self._clock()
            self._attempted_at, self._failure = now, error
            self._failures_in_a_row += 1
            if self._keys is not None:
                pause = min(FIRST_PAUSE * 2 ** min(self._failures_in_a_row - 1, 10), MAX_PAUSE)
                self._paused_until = now + pause

    def find(self, kid: str | None, alg: str) -> Any | None:
        """The key of ``kid`` that fits ``alg`` in the set, whatever its age."""
        with self._lock:
            keys = self._keys or []
        return select(keys, kid, alg)
