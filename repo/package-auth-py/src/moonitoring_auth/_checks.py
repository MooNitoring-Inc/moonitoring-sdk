"""The rules every module applies the same way: what an Organization id looks like, and which headers an application
may not set."""

from __future__ import annotations

import re

from .errors import ConfigurationError

_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
#: Set by the client itself, or would let the application take over the request.
_RESERVED_HEADERS = frozenset({"authorization", "host", "content-length", "content-type"})


def looks_like_uuid(value: object) -> bool:
    """Whether ``value`` is written like a UUID: 36 characters, hexadecimal digits in either case, dashes at 8, 13, 18
    and 23. Organization ids and Log in as sessions are."""
    return isinstance(value, str) and _UUID.fullmatch(value) is not None


def refuse_reserved_header(name: str) -> None:
    """Refuses a header of the application (fixed or from its header source) that the client sets itself."""
    if name.lower() in _RESERVED_HEADERS:
        raise ConfigurationError(
            f"the header {name} is set by the client itself; a gate's credential goes in Proxy-Authorization"
        )
