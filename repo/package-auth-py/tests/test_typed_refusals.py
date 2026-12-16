"""The issuer's refusals become one typed error: the shared fixture of every package, then the fake issuer."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode

import pytest

from conftest import ISSUER, TESTDATA, Fake
from moonitoring_auth import CallbackParams, OAuthError, OAuthErrorKind, Secret, StatusError, TooManyRequestsError
from moonitoring_auth.refusals import refusal_of

CASES: list[dict[str, Any]] = json.loads(Path(TESTDATA / "refusals.json").read_text(encoding="utf-8"))["cases"]
FIELDS = ("error", "error_kind", "description", "refusal", "reason", "organization", "retry_after", "status")


def answer_of(case: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
    headers = dict(case.get("headers", {}))
    if "content_type" in case:
        headers["content-type"] = case["content_type"]
    body = case["raw_body"].encode() if "raw_body" in case else json.dumps(case["body"]).encode()
    return case["status"], headers, body


def check(case: dict[str, Any], error: Exception) -> None:
    expect, name = case["expect"], case["name"]
    kinds = {"oauth": OAuthError, "too_many_requests": TooManyRequestsError, "status": StatusError}
    assert type(error) is kinds[expect["kind"]], name
    found = {field: getattr(error, field, None) for field in FIELDS}
    found["error_kind"] = error.kind.value if isinstance(error, OAuthError) else None
    assert found == {field: expect.get(field) for field in FIELDS}, name
    if isinstance(error, OAuthError):
        assert str(error).startswith(f"the authorization server refused the request: {expect['error']}"), name
        assert expect.get("description") is None or expect["description"] not in str(error), name


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_the_parser_reads_every_shared_case(case: dict[str, Any]) -> None:
    status, headers, body = answer_of(case)
    check(case, refusal_of("token", status, body, headers.get("retry-after")))


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_the_token_and_revocation_endpoints_raise_every_shared_case(fake: Fake, case: dict[str, Any]) -> None:
    client = fake.client()
    fake.canned = answer_of(case)
    with pytest.raises(Exception) as refused:
        client.refresh(Secret("refresh-0"))
    check(case, refused.value)
    with pytest.raises(Exception) as refused:
        client.revoke(Secret("refresh-0"))
    check(case, refused.value)


def test_too_many_requests_is_a_status_error_with_the_wait(fake: Fake) -> None:
    client = fake.client()
    fake.retry_after = "7"
    with pytest.raises(StatusError) as refused:
        client.refresh(Secret("refresh-0"))
    assert isinstance(refused.value, TooManyRequestsError)
    assert refused.value.status == 429 and refused.value.retry_after == 7
    fake.retry_after = "-1"
    with pytest.raises(TooManyRequestsError) as again:
        client.refresh(Secret("refresh-0"))
    assert again.value.retry_after is None


def test_a_refusal_keeps_only_what_is_safe_to_show() -> None:
    long = "x" * 400
    body = {
        "error": "organization_not_admitted",
        "error_description": "a\u0000b\u009fc" + long,
        "refusal": "not a code\u0001",
        "reason": "only\tbrokers",
        "organization": "o" * 65,
    }
    error = refusal_of("token", 403, json.dumps(body).encode())
    assert isinstance(error, OAuthError) and error.kind is OAuthErrorKind.ORGANIZATION_NOT_ADMITTED
    assert error.description == ("abc" + long)[:300]
    assert error.refusal is None and error.organization is None
    assert error.reason == "onlybrokers"


def test_a_callback_error_is_an_oauth_error_without_status(fake: Fake) -> None:
    client = fake.client()
    request = client.authorization_request()
    state = dict(parse_qsl(fake.authorize(request.url)))["state"]
    query = urlencode({"state": state, "iss": ISSUER, "error": "server_error", "error_description": "down\n"})
    with pytest.raises(OAuthError) as refused:
        client.finish_sign_in(request.pending, CallbackParams.from_query(query))
    assert refused.value.kind is OAuthErrorKind.SERVER_ERROR
    assert refused.value.status is None and refused.value.description == "down"
    assert OAuthError("temporarily-unavailable").kind is OAuthErrorKind.TEMPORARILY_UNAVAILABLE
    assert OAuthError("organization_not_admitted", refusal="inactive").refusal == "inactive"
    assert str(OAuthError("organization_not_admitted", "secret text", refusal="blocked")).endswith(
        "organization_not_admitted (blocked)"
    )
