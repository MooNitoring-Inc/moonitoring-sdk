//! A fake issuer on 127.0.0.1: discovery, JWKS, token, userinfo and revocation, with knobs that make it misbehave
//! in the ways the client must refuse. It signs with the synthetic key of `testdata/`.

#![allow(dead_code, missing_docs)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use moonitoring_auth::{Client, ClientConfig, Issuer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

pub const CLIENT_ID: &str = "test-app";
pub const CLIENT_SECRET: &str = "test-secret";
pub const SUBJECT: &str = "person-1";

const ISSUER_KEY: &str = include_str!("../../../../testdata/issuer-es256.pem");
const OTHER_KEY: &str = include_str!("../../../../testdata/other-es256.pem");
const ISSUER_JWK: &str = include_str!("../../../../testdata/issuer-es256.jwk.json");

/// How the ID token is made, to test each refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdTokenMode {
    Good,
    None,
    WrongNonce,
    NoNonce,
    WrongAudience,
    ManyAudiencesWithoutAzp,
    WrongIssuer,
    Expired,
    NotYetValid,
    NoIssuedAt,
    SignedWithOtherKey,
    SignedWithSharedSecret,
    AlgNone,
}

/// What the fake does and what it saw.
pub struct Knobs {
    pub openid_document: bool,
    pub metadata_issuer: Option<String>,
    pub iss_supported: bool,
    pub id_token: IdTokenMode,
    pub require_secret: bool,
    pub refresh_counter: u32,
    pub revoked: Vec<String>,
    pub userinfo_subject: String,
    pub basic_auth_seen: bool,
    /// The value of `x-gate` on the last discovery, as a proxy in front of the issuer would read it.
    pub gate_header: Option<String>,
    /// The codes issued: code → (challenge, nonce, redirect_uri).
    pub codes: HashMap<String, (String, Option<String>, String)>,
}

impl Default for Knobs {
    fn default() -> Self {
        Self {
            openid_document: true,
            metadata_issuer: None,
            iss_supported: true,
            id_token: IdTokenMode::Good,
            require_secret: false,
            refresh_counter: 0,
            revoked: Vec::new(),
            userinfo_subject: SUBJECT.into(),
            basic_auth_seen: false,
            gate_header: None,
            codes: HashMap::new(),
        }
    }
}

pub struct Fake {
    pub issuer: String,
    pub knobs: Mutex<Knobs>,
}

impl Fake {
    /// Starts the fake on a random port of 127.0.0.1.
    pub async fn start() -> Arc<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let fake = Arc::new(Self {
            issuer,
            knobs: Mutex::new(Knobs::default()),
        });
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(openid_document))
            .route(
                "/.well-known/oauth-authorization-server",
                get(oauth_document),
            )
            .route("/jwks", get(jwks))
            .route("/token", post(token))
            .route("/userinfo", get(userinfo))
            .route("/revoke", post(revoke))
            .with_state(Arc::clone(&fake));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        fake
    }

    pub fn knobs(&self) -> std::sync::MutexGuard<'_, Knobs> {
        self.knobs.lock().unwrap()
    }

    pub fn config(&self) -> ClientConfig {
        ClientConfig::new(CLIENT_ID)
            .issuer(Issuer::custom(&self.issuer).unwrap())
            .redirect_uri("https://app.example/auth/callback")
    }

    pub async fn client(&self) -> Client {
        Client::discover(self.config()).await.unwrap()
    }

    /// What the issuer's authorization page does: records the request and gives the query of its redirect.
    pub fn authorize(&self, url: &Url) -> String {
        let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(query["response_type"], "code");
        assert_eq!(query["code_challenge_method"], "S256");
        let code = format!("code-{}", self.knobs().codes.len());
        self.knobs().codes.insert(
            code.clone(),
            (
                query["code_challenge"].clone(),
                query.get("nonce").cloned(),
                query["redirect_uri"].clone(),
            ),
        );
        let mut answer = url::form_urlencoded::Serializer::new(String::new());
        answer
            .append_pair("code", &code)
            .append_pair("state", &query["state"]);
        answer.append_pair("iss", &self.issuer);
        answer.finish()
    }
}

fn metadata(fake: &Fake) -> Value {
    let knobs = fake.knobs();
    let base = &fake.issuer;
    json!({
        "issuer": knobs.metadata_issuer.clone().unwrap_or_else(|| base.clone()),
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "userinfo_endpoint": format!("{base}/userinfo"),
        "revocation_endpoint": format!("{base}/revoke"),
        "jwks_uri": format!("{base}/jwks"),
        "code_challenge_methods_supported": ["S256"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "authorization_response_iss_parameter_supported": knobs.iss_supported,
    })
}

async fn openid_document(State(fake): State<Arc<Fake>>, headers: HeaderMap) -> Response {
    fake.knobs().gate_header = headers
        .get("x-gate")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    if !fake.knobs().openid_document {
        return StatusCode::NOT_FOUND.into_response();
    }
    Json(metadata(&fake)).into_response()
}

async fn oauth_document(State(fake): State<Arc<Fake>>) -> Response {
    Json(metadata(&fake)).into_response()
}

async fn jwks() -> Json<Value> {
    let key: Value = serde_json::from_str(ISSUER_JWK).unwrap();
    Json(json!({ "keys": [key] }))
}

fn oauth_error(error: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": error }))).into_response()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Checks the client's credentials: Basic or the form for a confidential client, `client_id` for a public one.
fn client_ok(fake: &Fake, headers: &HeaderMap, form: &HashMap<String, String>) -> bool {
    if let Some(basic) = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Basic "))
    {
        fake.knobs().basic_auth_seen = true;
        let decoded = String::from_utf8(STANDARD.decode(basic).unwrap()).unwrap();
        return decoded == format!("{CLIENT_ID}:{CLIENT_SECRET}");
    }
    let id_ok = form.get("client_id").map(String::as_str) == Some(CLIENT_ID);
    if fake.knobs().require_secret {
        id_ok && form.get("client_secret").map(String::as_str) == Some(CLIENT_SECRET)
    } else {
        id_ok
    }
}

async fn token(
    State(fake): State<Arc<Fake>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    if !client_ok(&fake, &headers, &form) {
        return oauth_error("invalid_client");
    }
    let nonce = match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            let Some((challenge, nonce, redirect)) = form
                .get("code")
                .and_then(|code| fake.knobs().codes.remove(code))
            else {
                return oauth_error("invalid_grant");
            };
            let verifier = form.get("code_verifier").cloned().unwrap_or_default();
            let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
            if computed != challenge || form.get("redirect_uri") != Some(&redirect) {
                return oauth_error("invalid_grant");
            }
            nonce
        }
        Some("refresh_token") => {
            let expected = format!("refresh-{}", fake.knobs().refresh_counter);
            if form.get("refresh_token") != Some(&expected) {
                return oauth_error("invalid_grant");
            }
            fake.knobs().refresh_counter += 1;
            None
        }
        _ => return oauth_error("unsupported_grant_type"),
    };
    let refresh = format!("refresh-{}", fake.knobs().refresh_counter);
    let mut answer = json!({
        "access_token": format!("access-for-{SUBJECT}"),
        "token_type": "Bearer",
        "expires_in": 900,
        "refresh_token": refresh,
        "scope": "openid profile email",
    });
    if let Some(id_token) = id_token(&fake, nonce) {
        answer["id_token"] = id_token.into();
    }
    Json(answer).into_response()
}

fn id_token(fake: &Fake, nonce: Option<String>) -> Option<String> {
    let mode = fake.knobs().id_token;
    let now = now();
    let mut claims = json!({
        "iss": fake.issuer, "sub": SUBJECT, "aud": CLIENT_ID, "iat": now, "exp": now + 300,
        "email": "person@example.com", "email_verified": true, "name": "A Person",
    });
    if let Some(nonce) = nonce {
        claims["nonce"] = nonce.into();
    }
    match mode {
        IdTokenMode::None => return None,
        IdTokenMode::WrongNonce => claims["nonce"] = "another-nonce".into(),
        IdTokenMode::NoNonce => {
            claims.as_object_mut().unwrap().remove("nonce");
        }
        IdTokenMode::WrongAudience => claims["aud"] = "another-app".into(),
        IdTokenMode::ManyAudiencesWithoutAzp => claims["aud"] = json!([CLIENT_ID, "another-app"]),
        IdTokenMode::WrongIssuer => claims["iss"] = "https://evil.example".into(),
        IdTokenMode::Expired => claims["exp"] = (now - 3600).into(),
        IdTokenMode::NotYetValid => claims["nbf"] = (now + 3600).into(),
        IdTokenMode::NoIssuedAt => {
            claims.as_object_mut().unwrap().remove("iat");
        }
        _ => {}
    }
    Some(match mode {
        IdTokenMode::SignedWithOtherKey => sign(&claims, OTHER_KEY, "issuer-key"),
        IdTokenMode::SignedWithSharedSecret => {
            let header = Header::new(Algorithm::HS256);
            jsonwebtoken::encode(
                &header,
                &claims,
                &EncodingKey::from_secret(CLIENT_SECRET.as_bytes()),
            )
            .unwrap()
        }
        IdTokenMode::AlgNone => {
            let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
            let body = URL_SAFE_NO_PAD.encode(claims.to_string());
            format!("{header}.{body}.")
        }
        _ => sign(&claims, ISSUER_KEY, "issuer-key"),
    })
}

pub fn sign(claims: &Value, pem: &str, kid: &str) -> String {
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(kid.into());
    jsonwebtoken::encode(
        &header,
        claims,
        &EncodingKey::from_ec_pem(pem.as_bytes()).unwrap(),
    )
    .unwrap()
}

async fn userinfo(State(fake): State<Arc<Fake>>, headers: HeaderMap) -> Response {
    let bearer = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    if bearer != Some(&format!("access-for-{SUBJECT}")) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let subject = fake.knobs().userinfo_subject.clone();
    Json(json!({ "sub": subject, "email": "person@example.com", "name": "A Person" }))
        .into_response()
}

async fn revoke(
    State(fake): State<Arc<Fake>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    if !client_ok(&fake, &headers, &form) {
        return oauth_error("invalid_client");
    }
    if let Some(token) = form.get("token") {
        fake.knobs().revoked.push(token.clone());
    }
    StatusCode::OK.into_response()
}
