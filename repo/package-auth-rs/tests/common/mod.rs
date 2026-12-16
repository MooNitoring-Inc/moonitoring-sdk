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
/// The Organization of a person's sign-in, and another one of theirs.
pub const ORGANIZATION: &str = "6f1c2d3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f";
pub const OTHER_ORGANIZATION: &str = "0c9b8a7d-6e5f-4a3b-9c2d-1e0f9a8b7c6d";
/// A Log in as session, and the member of staff acting.
pub const SESSION: &str = "1b4e28ba-2fa1-41d2-883f-0016d3cca427";
pub const STAFF: &str = "staff-7";

pub const ISSUER_KEY: &str = include_str!("../../../../testdata/issuer-es256.pem");
pub const OTHER_KEY: &str = include_str!("../../../../testdata/other-es256.pem");
const ISSUER_JWK: &str = include_str!("../../../../testdata/issuer-es256.jwk.json");
const OTHER_JWK: &str = include_str!("../../../../testdata/other-es256.jwk.json");

/// How the keys endpoint answers (`testdata/key-cache.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeysMode {
    /// The issuer's key and `new-key`.
    Ok,
    /// The issuer's key only.
    OkOld,
    Status503,
    Status429,
    /// A proxy's 401, with an OAuth-shaped body.
    Status401,
    /// No answer within the client's timeout.
    Timeout,
    /// Only `new-key`: the issuer's key was removed.
    OkNew,
    /// Every connection closed at once.
    Unreachable,
}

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

/// How the answer to a Log in as code is made, to test each refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActAsMode {
    Good,
    WithoutActAs,
    OtherSession,
    WrongSid,
    NoActor,
    WrongClient,
    Expired,
    SignedWithOtherKey,
    WrongIssuer,
    WrongAudience,
    WrongOrganization,
    /// A person with no Organization: no `org`, no `active_organization`.
    NoOrganization,
    /// `org` in the token, no `active_organization` in the answer.
    OrganizationWithoutActive,
    /// `active_organization` in the answer, no `org` in the token.
    ActiveWithoutOrganization,
}

/// A code the fake issued.
#[derive(Debug, Clone)]
pub struct IssuedCode {
    pub challenge: String,
    pub nonce: Option<String>,
    pub redirect_uri: String,
    pub act_as_session: Option<String>,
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
    /// The codes issued.
    pub codes: HashMap<String, IssuedCode>,
    /// The Organization a person's tokens carry; `None` as for someone with several who chose none.
    pub active_organization: Option<String>,
    /// A switch is refused with `organization_not_admitted`, this refusal and this reason.
    pub refuse_switch: Option<(String, Option<String>)>,
    /// The `organization_id` of each refresh.
    pub switches: Vec<Option<String>>,
    /// Every token request answers 429 with `Retry-After: 7`.
    pub too_many_requests: bool,
    /// The value of `x-gate` on every call, by path.
    pub gates: Vec<(String, Option<String>)>,
    /// How many discovery documents were served.
    pub discoveries: u32,
    pub act_as: ActAsMode,
    /// A person's code is answered with the token of a Log in as session.
    pub answer_person_with_act_as: bool,
    /// A person's code and refreshes are answered with this access token and `active_organization`, and no ID
    /// token, as for an app that asks for Organization access only.
    pub access_token: Option<(String, Option<String>)>,
    /// The code of a Log in as session is answered with this token and `active_organization`.
    pub act_as_token: Option<(String, Option<String>)>,
    /// How the keys endpoint answers, and how many times it was called.
    pub keys: KeysMode,
    pub keys_calls: u32,
    /// How many grants reached the token endpoint.
    pub grants: u32,
    /// ID tokens are signed with `new-key` (`testdata/other-es256.pem`).
    pub sign_with_new_key: bool,
    /// The `scope` of the last authorization request, when it had one.
    pub scope_seen: Option<Option<String>>,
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
            active_organization: Some(ORGANIZATION.into()),
            refuse_switch: None,
            switches: Vec::new(),
            too_many_requests: false,
            gates: Vec::new(),
            discoveries: 0,
            act_as: ActAsMode::Good,
            answer_person_with_act_as: false,
            access_token: None,
            act_as_token: None,
            keys: KeysMode::OkOld,
            keys_calls: 0,
            grants: 0,
            sign_with_new_key: false,
            scope_seen: None,
        }
    }
}

pub struct Fake {
    pub issuer: String,
    /// The keys endpoint, served apart so that a connection can be closed without an answer.
    pub keys_uri: String,
    pub knobs: Mutex<Knobs>,
}

impl Fake {
    /// Starts the fake on a random port of 127.0.0.1.
    pub async fn start() -> Arc<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let keys = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let keys_uri = format!(
            "http://127.0.0.1:{}/jwks",
            keys.local_addr().unwrap().port()
        );
        let fake = Arc::new(Self {
            issuer,
            keys_uri,
            knobs: Mutex::new(Knobs::default()),
        });
        let keys_fake = Arc::clone(&fake);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = keys.accept().await else {
                    return;
                };
                tokio::spawn(serve_keys(Arc::clone(&keys_fake), stream));
            }
        });
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(openid_document))
            .route(
                "/.well-known/oauth-authorization-server",
                get(oauth_document),
            )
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

    /// The Console's `/act-as/authorize` of this fake (it serves nothing there: [`Fake::authorize_act_as`] plays it).
    pub fn act_as_endpoint(&self) -> String {
        format!("{}/act-as/authorize", self.issuer)
    }

    /// What the issuer's authorization page does: records the request and gives the query of its redirect.
    pub fn authorize(&self, url: &Url) -> String {
        let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(url.path(), "/authorize");
        assert_eq!(query["response_type"], "code");
        assert_eq!(query["code_challenge_method"], "S256");
        self.knobs().scope_seen = Some(query.get("scope").cloned());
        let code = self.issue(&query, None);
        let mut answer = url::form_urlencoded::Serializer::new(String::new());
        answer
            .append_pair("code", &code)
            .append_pair("state", &query["state"]);
        answer.append_pair("iss", &self.issuer);
        answer.finish()
    }

    /// What the Console's `/act-as/authorize` does: checks the address is an app's sign-in for a session, has
    /// `access` issue the session's code, and answers with the code and the `state` only, no `iss`.
    pub fn authorize_act_as(&self, url: &Url) -> String {
        let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(url.path(), "/act-as/authorize");
        let mut names: Vec<&str> = query.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "client_id",
                "code_challenge",
                "code_challenge_method",
                "redirect_uri",
                "response_type",
                "session",
                "state"
            ],
            "only the parameters the Console reads"
        );
        let code = self.issue(&query, Some(query["session"].clone()));
        let mut answer = url::form_urlencoded::Serializer::new(String::new());
        answer
            .append_pair("code", &code)
            .append_pair("state", &query["state"]);
        answer.finish()
    }

    fn issue(&self, query: &HashMap<String, String>, act_as_session: Option<String>) -> String {
        let code = format!("code-{}", self.knobs().codes.len());
        self.knobs().codes.insert(
            code.clone(),
            IssuedCode {
                challenge: query["code_challenge"].clone(),
                nonce: query.get("nonce").cloned(),
                redirect_uri: query["redirect_uri"].clone(),
                act_as_session,
            },
        );
        code
    }
}

/// Records the gate header of a call, as a proxy in front of the issuer would read it.
fn gate(fake: &Fake, path: &str, headers: &HeaderMap) {
    let value = headers
        .get("x-gate")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    fake.knobs().gates.push((path.to_string(), value));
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
        "jwks_uri": fake.keys_uri,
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
    gate(&fake, "discovery", &headers);
    fake.knobs().discoveries += 1;
    if !fake.knobs().openid_document {
        return StatusCode::NOT_FOUND.into_response();
    }
    Json(metadata(&fake)).into_response()
}

async fn oauth_document(State(fake): State<Arc<Fake>>) -> Response {
    Json(metadata(&fake)).into_response()
}

/// One connection to the keys endpoint, answered as the knobs say: counted, its `x-gate` recorded, then a key set,
/// a status, no answer at all, or a connection closed at once.
async fn serve_keys(fake: Arc<Fake>, mut stream: tokio::net::TcpStream) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    fake.knobs().keys_calls += 1;
    let mode = fake.knobs().keys;
    if mode == KeysMode::Unreachable {
        return;
    }
    let mut request = Vec::new();
    let mut buffer = [0u8; 1024];
    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
        match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => return,
            Ok(read) => request.extend_from_slice(&buffer[..read]),
        }
    }
    let text = String::from_utf8_lossy(&request);
    let gate_value = text
        .lines()
        .find_map(|line| line.strip_prefix("x-gate: ").map(str::to_string));
    fake.knobs().gates.push(("jwks".to_string(), gate_value));
    let issuer: Value = serde_json::from_str(ISSUER_JWK).unwrap();
    let mut new: Value = serde_json::from_str(OTHER_JWK).unwrap();
    new["kid"] = "new-key".into();
    let (status, body) = match mode {
        KeysMode::Ok => ("200 OK", json!({ "keys": [issuer, new] }).to_string()),
        KeysMode::OkOld => ("200 OK", json!({ "keys": [issuer] }).to_string()),
        KeysMode::OkNew => ("200 OK", json!({ "keys": [new] }).to_string()),
        KeysMode::Status503 => ("503 Service Unavailable", String::new()),
        KeysMode::Status429 => ("429 Too Many Requests", String::new()),
        KeysMode::Status401 => (
            "401 Unauthorized",
            json!({ "error": "invalid_client" }).to_string(),
        ),
        KeysMode::Timeout => {
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            return;
        }
        KeysMode::Unreachable => return,
    };
    let answer = format!(
        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(answer.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn oauth_error(error: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": error }))).into_response()
}

fn not_admitted(refusal: &str, reason: Option<&str>) -> Response {
    let mut body = json!({
        "error": "organization_not_admitted",
        "error_description": "the app may not work in this Organization",
        "refusal": refusal,
    });
    if let Some(reason) = reason {
        body["reason"] = reason.into();
    }
    (StatusCode::FORBIDDEN, Json(body)).into_response()
}

pub fn now() -> u64 {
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
    gate(&fake, "token", &headers);
    fake.knobs().grants += 1;
    if fake.knobs().too_many_requests {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", "7"), ("content-type", "application/problem+json")],
            r#"{"type":"urn:moonitoring:problem:too-many-requests","title":"Too many requests","status":429}"#,
        )
            .into_response();
    }
    if !client_ok(&fake, &headers, &form) {
        return oauth_error("invalid_client");
    }
    let nonce = match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            let Some(issued) = form
                .get("code")
                .and_then(|code| fake.knobs().codes.remove(code))
            else {
                return oauth_error("invalid_grant");
            };
            let verifier = form.get("code_verifier").cloned().unwrap_or_default();
            let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
            if computed != issued.challenge
                || form.get("redirect_uri") != Some(&issued.redirect_uri)
            {
                return oauth_error("invalid_grant");
            }
            if let Some(session) = issued.act_as_session {
                return act_as_answer(&fake, &session);
            }
            if fake.knobs().answer_person_with_act_as {
                return act_as_answer(&fake, SESSION);
            }
            issued.nonce
        }
        Some("refresh_token") => {
            let expected = format!("refresh-{}", fake.knobs().refresh_counter);
            if form.get("refresh_token") != Some(&expected) {
                return oauth_error("invalid_grant");
            }
            let asked = form.get("organization_id").cloned();
            fake.knobs().switches.push(asked.clone());
            if let Some(asked) = asked {
                let refused = fake.knobs().refuse_switch.clone();
                if let Some((refusal, reason)) = refused {
                    return not_admitted(&refusal, reason.as_deref());
                }
                fake.knobs().active_organization = Some(asked);
            }
            fake.knobs().refresh_counter += 1;
            if fake.knobs().answer_person_with_act_as {
                return act_as_answer(&fake, SESSION);
            }
            None
        }
        _ => return oauth_error("unsupported_grant_type"),
    };
    let refresh = format!("refresh-{}", fake.knobs().refresh_counter);
    if let Some((access_token, active_organization)) = fake.knobs().access_token.clone() {
        let mut answer = json!({
            "access_token": access_token, "token_type": "Bearer", "expires_in": 900, "refresh_token": refresh,
        });
        if let Some(organization) = active_organization {
            answer["active_organization"] = organization.into();
        }
        return Json(answer).into_response();
    }
    let mut answer = json!({
        "access_token": format!("access-for-{SUBJECT}"),
        "token_type": "Bearer",
        "expires_in": 900,
        "refresh_token": refresh,
        "scope": "openid profile email",
    });
    if let Some(organization) = fake.knobs().active_organization.clone() {
        answer["active_organization"] = organization.into();
    }
    if let Some(id_token) = id_token(&fake, nonce) {
        answer["id_token"] = id_token.into();
    }
    Json(answer).into_response()
}

/// The answer to the code of a Log in as session: the person's token naming the member of staff in `act` and the
/// session in `sid`, `act_as`, no refresh token and no ID token.
fn act_as_answer(fake: &Fake, session: &str) -> Response {
    if let Some((access_token, active_organization)) = fake.knobs().act_as_token.clone() {
        let mut answer = json!({
            "access_token": access_token, "token_type": "Bearer", "expires_in": 1800,
            "act_as": { "session": session, "ends_at": "2026-12-16T18:42:00Z" },
        });
        if let Some(organization) = active_organization {
            answer["active_organization"] = organization.into();
        }
        return Json(answer).into_response();
    }
    let mode = fake.knobs().act_as;
    let now = now();
    let mut claims = json!({
        "iss": fake.issuer, "sub": SUBJECT, "aud": "organization", "org": ORGANIZATION, "cell": "cell-1",
        "iat": now, "exp": now + 1800, "auth_time": now, "jti": "jti-1", "client_id": CLIENT_ID,
        "act": { "sub": STAFF }, "sid": session,
    });
    match mode {
        ActAsMode::WrongSid => claims["sid"] = "0c9b8a7d-0000-4a3b-9c2d-1e0f9a8b7c6d".into(),
        ActAsMode::NoActor => {
            claims.as_object_mut().unwrap().remove("act");
        }
        ActAsMode::WrongClient => claims["client_id"] = "another-app".into(),
        ActAsMode::Expired => claims["exp"] = (now - 3600).into(),
        ActAsMode::WrongIssuer => claims["iss"] = "https://evil.example".into(),
        ActAsMode::WrongAudience => claims["aud"] = "client".into(),
        ActAsMode::WrongOrganization => claims["org"] = OTHER_ORGANIZATION.into(),
        ActAsMode::NoOrganization | ActAsMode::ActiveWithoutOrganization => {
            claims.as_object_mut().unwrap().remove("org");
            claims.as_object_mut().unwrap().remove("cell");
        }
        _ => {}
    }
    let key = if mode == ActAsMode::SignedWithOtherKey {
        OTHER_KEY
    } else {
        ISSUER_KEY
    };
    let mut answer = json!({
        "access_token": sign(&claims, key, "issuer-key"),
        "token_type": "Bearer",
        "expires_in": 1800,
        "active_organization": ORGANIZATION,
        "act_as": { "session": session, "ends_at": "2026-12-16T18:42:00Z" },
    });
    match mode {
        ActAsMode::WithoutActAs => {
            answer.as_object_mut().unwrap().remove("act_as");
        }
        ActAsMode::OtherSession => {
            answer["act_as"]["session"] = "0c9b8a7d-1111-4a3b-9c2d-1e0f9a8b7c6d".into();
        }
        ActAsMode::NoOrganization | ActAsMode::OrganizationWithoutActive => {
            answer
                .as_object_mut()
                .unwrap()
                .remove("active_organization");
        }
        _ => {}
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
        _ if fake.knobs().sign_with_new_key => sign(&claims, OTHER_KEY, "new-key"),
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
    gate(&fake, "userinfo", &headers);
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
    gate(&fake, "revocation", &headers);
    if !client_ok(&fake, &headers, &form) {
        return oauth_error("invalid_client");
    }
    if let Some(token) = form.get("token") {
        fake.knobs().revoked.push(token.clone());
    }
    StatusCode::OK.into_response()
}

/// The access token of a case of `testdata/access-tokens.json`, and the `active_organization` of its answer.
pub fn access_token_case(fake: &Fake, case: &Value) -> (String, Option<String>) {
    let active = case["active_organization"].as_str().map(str::to_string);
    if let Some(opaque) = case.get("opaque").and_then(Value::as_str) {
        return (opaque.to_string(), active);
    }
    let fixture: Value =
        serde_json::from_str(include_str!("../../../../testdata/access-tokens.json")).unwrap();
    let mut claims = fixture["base"].as_object().unwrap().clone();
    for (name, value) in case["claims"].as_object().unwrap() {
        claims.insert(name.clone(), value.clone());
    }
    let now = now() as i64;
    let claims: serde_json::Map<String, Value> = claims
        .into_iter()
        .filter(|(_, value)| !value.is_null())
        .map(|(name, value)| {
            let value = match value.as_str() {
                Some("$issuer") => Value::from(fake.issuer.clone()),
                Some("$session") => Value::from(SESSION),
                Some("$null") => Value::Null,
                Some("$client_id") => Value::from(CLIENT_ID),
                Some("$now") => Value::from(now),
                Some(text) if text.starts_with("$now+") => {
                    Value::from(now + text[5..].parse::<i64>().unwrap())
                }
                Some(text) if text.starts_with("$now-") => {
                    Value::from(now - text[5..].parse::<i64>().unwrap())
                }
                _ => value,
            };
            (name, value)
        })
        .collect();
    let key = if case.get("signed_by").and_then(Value::as_str) == Some("other") {
        OTHER_KEY
    } else {
        ISSUER_KEY
    };
    let kid = case
        .get("kid")
        .and_then(Value::as_str)
        .unwrap_or("issuer-key");
    (sign(&Value::Object(claims), key, kid), active)
}
