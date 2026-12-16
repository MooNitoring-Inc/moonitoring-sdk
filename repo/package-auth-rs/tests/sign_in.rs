//! A whole sign-in against the fake issuer, and what the client then does with the tokens.

mod common;

use common::{CLIENT_SECRET, Fake, SUBJECT};
use moonitoring_auth::{
    AuthorizationOptions, CallbackParams, Client, Error, Issuer, Secret, TokenTypeHint,
};

async fn signed_in(fake: &Fake, client: &Client) -> moonitoring_auth::Tokens {
    let request = client
        .authorization_request(AuthorizationOptions::default())
        .unwrap();
    let answer = fake.authorize(request.url());
    let callback = CallbackParams::from_query(&answer).unwrap();
    client
        .finish_sign_in(request.pending(), &callback)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_public_client_signs_in_and_gets_verified_claims() {
    let fake = Fake::start().await;
    let client = fake.client().await;
    let tokens = signed_in(&fake, &client).await;
    let claims = tokens.id_token_claims().expect("verified claims");
    assert_eq!(claims.subject(), SUBJECT);
    assert_eq!(claims.email(), Some("person@example.com"));
    assert_eq!(tokens.refresh_token().unwrap().expose(), "refresh-0");
    assert!(!fake.knobs().basic_auth_seen);
}

#[tokio::test]
async fn the_request_carries_pkce_state_nonce_and_scopes() {
    let fake = Fake::start().await;
    let client = fake.client().await;
    let request = client
        .authorization_request(
            AuthorizationOptions::default()
                .prompt("login")
                .param("ui_locales", "it"),
        )
        .unwrap();
    let query: std::collections::HashMap<_, _> = request.url().query_pairs().into_owned().collect();
    assert_eq!(query["client_id"], "test-app");
    assert_eq!(query["scope"], "openid profile email");
    assert_eq!(query["code_challenge_method"], "S256");
    assert_eq!(query["prompt"], "login");
    assert_eq!(query["ui_locales"], "it");
    assert!(request.pending().state().matches(&query["state"]));
    assert!(request.pending().nonce().unwrap().matches(&query["nonce"]));
    assert!(
        !query
            .values()
            .any(|value| value == request.pending().verifier().expose())
    );
    assert!(!format!("{:?}", request.pending()).contains(&query["state"]));

    let refused =
        client.authorization_request(AuthorizationOptions::default().param("state", "mine"));
    assert!(matches!(refused, Err(Error::Configuration(_))));
}

#[tokio::test]
async fn a_confidential_client_authenticates_with_its_secret() {
    let fake = Fake::start().await;
    fake.knobs().require_secret = true;
    let client = Client::discover(fake.config().client_secret(Secret::new(CLIENT_SECRET)))
        .await
        .unwrap();
    signed_in(&fake, &client).await;
    assert!(
        fake.knobs().basic_auth_seen,
        "client_secret_basic is preferred"
    );
}

#[tokio::test]
async fn discovery_falls_back_to_the_oauth_metadata() {
    let fake = Fake::start().await;
    fake.knobs().openid_document = false;
    let client = fake.client().await;
    assert_eq!(client.metadata().issuer(), fake.issuer);
}

#[tokio::test]
async fn a_document_that_names_another_issuer_is_refused() {
    let fake = Fake::start().await;
    fake.knobs().metadata_issuer = Some("https://evil.example".into());
    let refused = Client::discover(fake.config()).await;
    assert!(matches!(refused, Err(Error::Discovery(_))));
}

#[tokio::test]
async fn a_refresh_rotates_the_refresh_token() {
    let fake = Fake::start().await;
    let client = fake.client().await;
    let tokens = signed_in(&fake, &client).await;
    let renewed = client
        .refresh(tokens.refresh_token().unwrap())
        .await
        .unwrap();
    assert_eq!(renewed.refresh_token().unwrap().expose(), "refresh-1");
    assert!(
        renewed.id_token_claims().is_some(),
        "a new ID token is verified"
    );
    let reused = client.refresh(tokens.refresh_token().unwrap()).await;
    assert!(matches!(reused, Err(Error::OAuth(ref error)) if error.error() == "invalid_grant"));
}

#[tokio::test]
async fn revocation_and_userinfo() {
    let fake = Fake::start().await;
    let client = fake.client().await;
    let tokens = signed_in(&fake, &client).await;
    let info = client
        .userinfo_of(tokens.access_token(), SUBJECT)
        .await
        .unwrap();
    assert_eq!(info.name(), Some("A Person"));
    client
        .revoke(tokens.refresh_token().unwrap(), TokenTypeHint::RefreshToken)
        .await
        .unwrap();
    assert_eq!(fake.knobs().revoked, vec!["refresh-0".to_string()]);
}

#[tokio::test]
async fn userinfo_about_another_person_is_refused() {
    let fake = Fake::start().await;
    let client = fake.client().await;
    let tokens = signed_in(&fake, &client).await;
    fake.knobs().userinfo_subject = "person-2".into();
    let refused = client.userinfo_of(tokens.access_token(), SUBJECT).await;
    assert!(matches!(
        refused,
        Err(Error::IdToken(
            moonitoring_auth::IdTokenError::SubjectMismatch
        ))
    ));
}

#[tokio::test]
async fn production_is_the_issuer_unless_stage_is_chosen() {
    let config = moonitoring_auth::ClientConfig::new("app");
    assert_eq!(config.issuer_of(), &Issuer::production());
    let stage = config.environment(moonitoring_auth::Environment::Stage);
    assert_eq!(
        stage.issuer_of().as_str(),
        "https://stage-access.moonitoring.com"
    );
}

#[tokio::test]
async fn an_extra_header_reaches_the_issuer() {
    let fake = Fake::start().await;
    Client::discover(fake.config().header("x-gate", Secret::new("pass")))
        .await
        .unwrap();
    assert_eq!(fake.knobs().gate_header.as_deref(), Some("pass"));
}
