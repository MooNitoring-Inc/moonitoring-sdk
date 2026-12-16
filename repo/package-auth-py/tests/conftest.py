"""A fake issuer behind ``httpx.MockTransport``, with knobs that make it misbehave in the ways the client must refuse.
It signs with the synthetic key of ``testdata/``, and plays the Console's ``/act-as/authorize`` page too."""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, parse_qsl, urlencode, urlsplit

import httpx
import jwt
import pytest

from moonitoring_auth import Client, ClientConfig, Issuer

TESTDATA = Path(__file__).resolve().parents[3] / "testdata"
ISSUER_KEY = (TESTDATA / "issuer-es256.pem").read_text()
OTHER_KEY = (TESTDATA / "other-es256.pem").read_text()
ISSUER_JWK = json.loads((TESTDATA / "issuer-es256.jwk.json").read_text())
#: The key the issuer rotates to: published by the keys endpoint only when it answers ``ok``.
NEW_JWK = {**json.loads((TESTDATA / "other-es256.jwk.json").read_text()), "kid": "new-key"}

ISSUER = "https://id.example"
CLIENT_ID = "test-app"
CLIENT_SECRET = "test-secret"
SUBJECT = "person-1"
REDIRECT = "https://app.example/auth/callback"
ORGANIZATION = "6f1c2d3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f"
OTHER_ORGANIZATION = "0b1c2d3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e"
CONSOLE = "https://console.example/act-as/authorize"
SESSION = "3a2b1c0d-9e8f-4a7b-8c6d-5e4f3a2b1c0d"
STAFF = "staff-1"
ACT_AS_LIFETIME = 600


@dataclasses.dataclass
class Fake:
    openid_document: bool = True
    metadata_issuer: str | None = None
    iss_supported: bool = True
    id_token: str = "good"
    require_secret: bool = False
    refresh_counter: int = 0
    userinfo_subject: str = SUBJECT
    basic_auth_seen: bool = False
    gate_header: str | None = None
    revoked: list[str] = dataclasses.field(default_factory=list)
    hints: list[str] = dataclasses.field(default_factory=list)
    codes: dict[str, tuple[str, str | None, str, str | None]] = dataclasses.field(default_factory=dict)
    # The Organizations, and the knobs of the typed refusals.
    organization: str | None = ORGANIZATION
    # A case of testdata/access-tokens.json: the access token of every answer, with no ID token.
    access_token_case: dict[str, Any] | None = None
    # A case of ``act_as_cases``: the token and ``active_organization`` of the Log in as answer.
    act_as_case: dict[str, Any] | None = None
    jwks_down: bool = False
    # The keys endpoint (testdata/key-cache.json): ``ok``, ``ok_old``, ``ok_new``, ``503``, ``429``, ``401``,
    # ``timeout`` or ``unreachable``; and the key the tokens are signed with, ``issuer-key`` or ``new-key``.
    keys_endpoint: str = "ok_old"
    keys_calls: int = 0
    # The read timeout of every call to the keys endpoint, and how long it takes to answer.
    keys_timeouts: list[float | None] = dataclasses.field(default_factory=list)
    keys_delay: float = 0.0
    token_key: str = "issuer-key"
    refuse_switch: bool = False
    retry_after: str | None = None
    canned: tuple[int, dict[str, str], bytes] | None = None
    # What reached the issuer: the endpoint and the ``x-gate`` header of every call.
    gates: list[tuple[str, str | None]] = dataclasses.field(default_factory=list)
    token_calls: int = 0
    # Log in as: how the session's token or answer is spoiled, and a person's answer with ``act_as``.
    act_as_token: str = "good"
    person_act_as: bool = False
    # The token endpoint answers with a redirect to a page that would give tokens.
    redirect_token: bool = False
    followed: bool = False

    def config(self, **overrides: Any) -> ClientConfig:
        return ClientConfig(CLIENT_ID, issuer=Issuer(ISSUER), redirect_uri=REDIRECT, **overrides)

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def client(self, **overrides: Any) -> Client:
        return Client.discover(self.config(**overrides), http_client=httpx.Client(transport=self.transport()))

    def authorize(self, url: str) -> str:
        """What the issuer's page does: records the request and gives the query of its redirect."""
        query = {key: values[0] for key, values in parse_qs(urlsplit(url).query).items()}
        assert query["response_type"] == "code"
        assert query["code_challenge_method"] == "S256"
        code = f"code-{len(self.codes)}"
        self.codes[code] = (query["code_challenge"], query.get("nonce"), query["redirect_uri"], None)
        return urlencode({"code": code, "state": query["state"], "iss": ISSUER})

    def authorize_act_as(self, url: str) -> str:
        """What the Console's page does: a code bound to the session, and a redirect without ``iss``."""
        assert url.startswith(f"{CONSOLE}?")
        query = {key: values[0] for key, values in parse_qs(urlsplit(url).query).items()}
        expected = {"response_type", "client_id", "redirect_uri", "code_challenge", "code_challenge_method", "state"}
        assert set(query) == {*expected, "session"}
        assert query["response_type"] == "code" and query["code_challenge_method"] == "S256"
        code = f"act-as-code-{len(self.codes)}"
        self.codes[code] = (query["code_challenge"], None, query["redirect_uri"], query["session"])
        return urlencode({"code": code, "state": query["state"]})

    # The endpoints.

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path in {"/.well-known/openid-configuration", "/jwks", "/token", "/userinfo", "/revoke"}:
            self.gates.append((path, request.headers.get("x-gate")))
        if path in {"/token", "/revoke"} and self.canned is not None:
            status, headers, body = self.canned
            return httpx.Response(status, headers=headers, content=body)
        if path == "/.well-known/openid-configuration":
            self.gate_header = request.headers.get("x-gate")
            return httpx.Response(200, json=self.metadata()) if self.openid_document else httpx.Response(404)
        if path == "/.well-known/oauth-authorization-server":
            return httpx.Response(200, json=self.metadata())
        if path == "/jwks":
            return self.keys(request)
        if path == "/token" and self.redirect_token:
            return httpx.Response(302, headers={"location": f"{ISSUER}/elsewhere"})
        if path == "/elsewhere":
            self.followed = True
            return httpx.Response(200, json={"access_token": "stolen", "token_type": "Bearer"})
        if path == "/token":
            return self.token(request)
        if path == "/userinfo":
            if request.headers.get("authorization") != f"Bearer access-for-{SUBJECT}":
                return httpx.Response(401)
            return httpx.Response(200, json={"sub": self.userinfo_subject, "name": "A Person"})
        if path == "/revoke":
            form = dict(parse_qsl(request.content.decode()))
            if not self.client_ok(request, form):
                return error("invalid_client")
            self.revoked.append(form["token"])
            self.hints.append(form.get("token_type_hint", ""))
            return httpx.Response(200)
        return httpx.Response(404)

    def keys(self, request: httpx.Request) -> httpx.Response:
        self.keys_calls += 1
        self.keys_timeouts.append(request.extensions.get("timeout", {}).get("read"))
        if self.keys_delay:
            time.sleep(self.keys_delay)
        mode = "503" if self.jwks_down else self.keys_endpoint
        if mode == "timeout":
            raise httpx.ReadTimeout("the keys endpoint did not answer", request=request)
        if mode == "unreachable":
            raise httpx.ConnectError("the keys endpoint cannot be reached", request=request)
        if mode == "401":
            return httpx.Response(401, json={"error": "invalid_client"})
        if mode in {"503", "429"}:
            return httpx.Response(int(mode), headers={"retry-after": "5"})
        published = {"ok": [ISSUER_JWK, NEW_JWK], "ok_new": [NEW_JWK]}.get(mode, [ISSUER_JWK])
        return httpx.Response(200, json={"keys": published})

    def signer(self) -> tuple[str, str]:
        """The key the tokens are signed with, and its ``kid``."""
        return (OTHER_KEY, "new-key") if self.token_key == "new-key" else (ISSUER_KEY, "issuer-key")

    def metadata(self) -> dict[str, Any]:
        return {
            "issuer": self.metadata_issuer or ISSUER,
            "authorization_endpoint": f"{ISSUER}/authorize",
            "token_endpoint": f"{ISSUER}/token",
            "userinfo_endpoint": f"{ISSUER}/userinfo",
            "revocation_endpoint": f"{ISSUER}/revoke",
            "jwks_uri": f"{ISSUER}/jwks",
            "code_challenge_methods_supported": ["S256"],
            "id_token_signing_alg_values_supported": ["ES256"],
            "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
            "authorization_response_iss_parameter_supported": self.iss_supported,
        }

    def client_ok(self, request: httpx.Request, form: dict[str, str]) -> bool:
        authorization = request.headers.get("authorization", "")
        if authorization.startswith("Basic "):
            self.basic_auth_seen = True
            return base64.b64decode(authorization[6:]).decode() == f"{CLIENT_ID}:{CLIENT_SECRET}"
        if form.get("client_id") != CLIENT_ID:
            return False
        return not self.require_secret or form.get("client_secret") == CLIENT_SECRET

    def token(self, request: httpx.Request) -> httpx.Response:
        self.token_calls += 1
        if self.retry_after is not None:
            return httpx.Response(429, headers={"retry-after": self.retry_after})
        form = dict(parse_qsl(request.content.decode()))
        if not self.client_ok(request, form):
            return error("invalid_client")
        nonce: str | None = None
        if form.get("grant_type") == "authorization_code":
            issued = self.codes.pop(form.get("code", ""), None)
            if issued is None:
                return error("invalid_grant")
            challenge, nonce, redirect, session = issued
            digest = hashlib.sha256(form.get("code_verifier", "").encode()).digest()
            computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
            if computed != challenge or form.get("redirect_uri") != redirect:
                return error("invalid_grant")
            if session is not None:
                return self.act_as_answer(session)
        elif form.get("grant_type") == "refresh_token":
            if form.get("refresh_token") != f"refresh-{self.refresh_counter}":
                return error("invalid_grant")
            switch = form.get("organization_id")
            if switch is not None and self.refuse_switch:
                return httpx.Response(
                    403,
                    json={
                        "error": "organization_not_admitted",
                        "error_description": "the app may not work in this Organization",
                        "refusal": "blocked",
                        "reason": "Only insurance brokers",
                    },
                )
            self.organization = switch or self.organization
            self.refresh_counter += 1
        else:
            return error("unsupported_grant_type")
        answer: dict[str, Any] = {
            "access_token": f"access-for-{SUBJECT}",
            "token_type": "Bearer",
            "expires_in": 900,
            "refresh_token": f"refresh-{self.refresh_counter}",
            "scope": "openid profile email",
            "active_organization": self.organization,
        }
        id_token = self.make_id_token(nonce)
        if id_token is not None:
            answer["id_token"] = id_token
        if self.access_token_case is not None:
            answer.pop("id_token", None)
            answer["access_token"] = fixture_access_token(self.access_token_case, signer=self.signer())
            answer["active_organization"] = self.access_token_case["active_organization"]
        if answer["active_organization"] is None:
            del answer["active_organization"]
        if self.person_act_as:
            answer["act_as"] = {"session": SESSION, "ends_at": "2026-12-16T18:00:00Z"}
        return httpx.Response(200, json=answer)

    def act_as_answer(self, session: str) -> httpx.Response:
        """The answer for a Log in as code: the session's access token and ``act_as``; no refresh, no ID token."""
        mode = self.act_as_token
        answer: dict[str, Any] = {
            "access_token": self.make_act_as_token(session),
            "token_type": "Bearer",
            "expires_in": 900,
            **({} if self.organization is None else {"active_organization": self.organization}),
            "act_as": {"session": OTHER_ORGANIZATION if mode == "other_session" else session, "ends_at": "later"},
        }
        if self.act_as_case is not None:
            answer["access_token"] = fixture_access_token(self.act_as_case, session)
            answer.pop("active_organization", None)
            if self.act_as_case["active_organization"] is not None:
                answer["active_organization"] = self.act_as_case["active_organization"]
        if mode == "no_act_as":
            del answer["act_as"]
        return httpx.Response(200, json=answer)

    def make_act_as_token(self, session: str) -> str:
        mode, now = self.act_as_token, int(time.time())
        claims: dict[str, Any] = {
            "iss": ISSUER,
            "sub": SUBJECT,
            "aud": "organization",
            "org": self.organization,
            "exp": now + ACT_AS_LIFETIME,
            "iat": now,
            "jti": "act-as-token-1",
            "auth_time": now,
            "client_id": CLIENT_ID,
            "act": {"sub": STAFF},
            "sid": session,
        }
        changes: dict[str, Any] = {
            "wrong_sid": {"sid": OTHER_ORGANIZATION},
            "wrong_client": {"client_id": "another-app"},
            "expired": {"exp": now - 3600},
            "no_actor": {"act": {"sub": ""}},
            "wrong_issuer": {"iss": "https://evil.example"},
            "wrong_aud": {"aud": "another-app"},
            "two_audiences": {"aud": ["organization", "another-app"]},
            "audience_list": {"aud": ["organization"]},
            "wrong_org": {"org": OTHER_ORGANIZATION},
            "org_without_active_organization": {"org": ORGANIZATION},
        }
        claims.update(changes.get(mode, {}))
        if claims["org"] is None:
            del claims["org"]
        if mode == "active_organization_without_org":
            del claims["org"]
        if mode == "no_act":
            del claims["act"]
        key = OTHER_KEY if mode == "other_key" else ISSUER_KEY
        return jwt.encode(claims, key, algorithm="ES256", headers={"kid": "issuer-key"})

    def make_id_token(self, nonce: str | None) -> str | None:
        mode, now = self.id_token, int(time.time())
        claims: dict[str, Any] = {
            "iss": ISSUER,
            "sub": SUBJECT,
            "aud": CLIENT_ID,
            "iat": now,
            "exp": now + 300,
            "email": "person@example.com",
            "name": "A Person",
        }
        if nonce is not None:
            claims["nonce"] = nonce
        changes: dict[str, Any] = {
            "wrong_nonce": {"nonce": "another"},
            "wrong_audience": {"aud": "another-app"},
            "many_audiences": {"aud": [CLIENT_ID, "another-app"]},
            "wrong_issuer": {"iss": "https://evil.example"},
            "expired": {"exp": now - 3600},
            "not_yet_valid": {"nbf": now + 3600},
        }
        claims.update(changes.get(mode, {}))
        if mode == "none":
            return None
        if mode == "no_nonce":
            claims.pop("nonce", None)
        if mode == "no_iat":
            claims.pop("iat")
        if mode == "other_key":
            return jwt.encode(claims, OTHER_KEY, algorithm="ES256", headers={"kid": "issuer-key"})
        if mode == "shared_secret":
            return jwt.encode(claims, CLIENT_SECRET * 4, algorithm="HS256")
        if mode == "alg_none":
            header = base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode()
            body = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
            return f"{header}.{body}."
        key, kid = self.signer()
        return jwt.encode(claims, key, algorithm="ES256", headers={"kid": kid})


ACCESS_TOKENS: dict[str, Any] = json.loads((TESTDATA / "access-tokens.json").read_text(encoding="utf-8"))


def fixture_access_token(
    case: dict[str, Any], session: str | None = None, signer: tuple[str, str] = (ISSUER_KEY, "issuer-key")
) -> str:
    """The access token of a case of testdata/access-tokens.json, as its description says to build it."""
    if "opaque" in case:
        opaque: str = case["opaque"]
        return opaque
    now = int(time.time())

    def value(raw: Any) -> Any:
        if raw == "$issuer":
            return ISSUER
        if raw == "$client_id":
            return CLIENT_ID
        if raw == "$session":
            return session
        if raw == "$null":
            return None
        if isinstance(raw, str) and raw.startswith("$now"):
            return now + int(raw[4:] or 0)
        return raw

    merged = {**ACCESS_TOKENS["base"], **case["claims"]}
    # A member set to null is left out; one set to "$null" is written as JSON null.
    claims = {name: value(raw) for name, raw in merged.items() if raw is not None}
    key, kid = (OTHER_KEY, "issuer-key") if case.get("signed_by") == "other" else signer
    return jwt.encode(claims, key, algorithm="ES256", headers={"kid": kid})


def error(code: str) -> httpx.Response:
    return httpx.Response(400, json={"error": code})


@pytest.fixture
def fake() -> Fake:
    return Fake()
