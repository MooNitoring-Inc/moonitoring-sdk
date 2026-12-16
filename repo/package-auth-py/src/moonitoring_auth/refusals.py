"""What an answer that is not 2xx means: too many requests, the issuer's own refusal, or a status alone."""

from __future__ import annotations

import json
import re
import unicodedata
from typing import TypeGuard

from .errors import OAuthError, StatusError, TooManyRequestsError

#: The ``type`` of a MooNitoring Problem Details, followed by its slug.
PROBLEM_TYPE = "urn:moonitoring:problem:"
_ERROR_CODE = re.compile(r"[\x20\x21\x23-\x5b\x5d-\x7e]{1,128}")
_SECONDS = re.compile(r"[0-9]{1,12}")


def is_error_code(code: object) -> TypeGuard[str]:
    """Whether ``code`` is an OAuth error code: 1 to 128 printable ASCII characters without ``"`` or ``\\`` (RFC 6749,
    appendix A.7)."""
    return isinstance(code, str) and _ERROR_CODE.fullmatch(code) is not None


def printable(text: str | None) -> str | None:
    """A server's text, without control characters and cut at 300 characters, before it enters an error."""
    if text is None:
        return None
    return "".join(character for character in text if unicodedata.category(character) != "Cc")[:300]


def retry_after(value: str | None) -> int | None:
    """``Retry-After`` as whole seconds, when it is a non-negative integer (not a date)."""
    if value is None or _SECONDS.fullmatch(value.strip()) is None:
        return None
    return int(value.strip())


def refusal_of(endpoint: str, status: int, body: bytes, retry: str | None = None) -> StatusError | OAuthError:
    """The error of an answer with ``status`` and ``body`` (``retry`` is its ``Retry-After``), in this order: status
    429; an error of RFC 6749 (``error``); a MooNitoring Problem Details (``type``); else the status alone."""
    if status == 429:
        return TooManyRequestsError(endpoint, retry_after(retry))
    try:
        document = json.loads(body)
    except ValueError:
        document = None
    if not isinstance(document, dict):
        return StatusError(endpoint, status)
    error, description = document.get("error"), document.get("error_description")
    if not is_error_code(error):
        kind = document.get("type")
        slug = kind[len(PROBLEM_TYPE) :] if isinstance(kind, str) and kind.startswith(PROBLEM_TYPE) else None
        if not is_error_code(slug):
            return StatusError(endpoint, status)
        error, description = slug, document.get("title")
    refusal = document.get("refusal")
    return OAuthError(
        error,
        _text(description),
        refusal=refusal if is_error_code(refusal) else None,
        reason=_text(document.get("reason")),
        organization=_organization(document.get("organization")),
        status=status,
    )


def _text(value: object) -> str | None:
    return printable(value) if isinstance(value, str) else None


def _organization(value: object) -> str | None:
    if isinstance(value, str) and 0 < len(value) <= 64 and value.isprintable():
        return value
    return None
