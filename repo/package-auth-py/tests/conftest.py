"""A fake issuer behind ``httpx.MockTransport``, with knobs that make it misbehave in the ways the client must refuse.
It signs with the synthetic key of ``testdata/``."""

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

ISSUER = "https://id.example"
CLIENT_ID = "test-app"
CLIENT_SECRET = "test-secret"
SUBJECT = "person-1"
REDIRECT = "https://app.example/auth/callback"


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
    codes: dict[str, tuple[str, str | None, str]] = dataclasses.field(default_factory=dict)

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
        self.codes[code] = (query["code_challenge"], query.get("nonce"), query["redirect_uri"])
        return urlencode({"code": code, "state": query["state"], "iss": ISSUER})

    # The endpoints.

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/.well-known/openid-configuration":
            self.gate_header = request.headers.get("x-gate")
            return httpx.Response(200, json=self.metadata()) if self.openid_document else httpx.Response(404)
        if path == "/.well-known/oauth-authorization-server":
            return httpx.Response(200, json=self.metadata())
        if path == "/jwks":
            return httpx.Response(200, json={"keys": [ISSUER_JWK]})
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
            return httpx.Response(200)
        return httpx.Response(404)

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
        form = dict(parse_qsl(request.content.decode()))
        if not self.client_ok(request, form):
            return error("invalid_client")
        nonce: str | None = None
        if form.get("grant_type") == "authorization_code":
            issued = self.codes.pop(form.get("code", ""), None)
            if issued is None:
                return error("invalid_grant")
            challenge, nonce, redirect = issued
            digest = hashlib.sha256(form.get("code_verifier", "").encode()).digest()
            computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
            if computed != challenge or form.get("redirect_uri") != redirect:
                return error("invalid_grant")
        elif form.get("grant_type") == "refresh_token":
            if form.get("refresh_token") != f"refresh-{self.refresh_counter}":
                return error("invalid_grant")
            self.refresh_counter += 1
        else:
            return error("unsupported_grant_type")
        answer: dict[str, Any] = {
            "access_token": f"access-for-{SUBJECT}",
            "token_type": "Bearer",
            "expires_in": 900,
            "refresh_token": f"refresh-{self.refresh_counter}",
            "scope": "openid profile email",
        }
        id_token = self.make_id_token(nonce)
        if id_token is not None:
            answer["id_token"] = id_token
        return httpx.Response(200, json=answer)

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
        return jwt.encode(claims, ISSUER_KEY, algorithm="ES256", headers={"kid": "issuer-key"})


def error(code: str) -> httpx.Response:
    return httpx.Response(400, json={"error": code})


@pytest.fixture
def fake() -> Fake:
    return Fake()
