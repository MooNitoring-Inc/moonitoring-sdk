//! An issuer behind a gate: headers made before every call, and metadata the application keeps itself.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use common::Fake;
use moonitoring_auth::{
    AuthorizationOptions, CallbackParams, Client, Error, ProviderMetadata, Secret,
};

#[tokio::test]
async fn every_call_carries_the_headers_of_the_source_made_just_before_it() {
    let fake = Fake::start().await;
    let counter = Arc::new(AtomicU32::new(0));
    let source = {
        let counter = Arc::clone(&counter);
        move || {
            let made = counter.fetch_add(1, Ordering::SeqCst);
            async move {
                Ok::<_, Error>(vec![(
                    "x-gate".to_string(),
                    Secret::new(format!("token-{made}")),
                )])
            }
        }
    };
    let config = fake
        .config()
        .header("x-gate", Secret::new("fixed"))
        .header_source(source);
    let client = Client::discover(config).await.unwrap();
    let request = client
        .authorization_request(AuthorizationOptions::default())
        .unwrap();
    let answer = fake.authorize(request.url());
    let tokens = client
        .finish_sign_in(
            request.pending(),
            &CallbackParams::from_query(&answer).unwrap(),
        )
        .await
        .unwrap();
    client.userinfo(tokens.access_token()).await.unwrap();
    let gates = fake.knobs().gates.clone();
    let paths: Vec<&str> = gates.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(paths, ["discovery", "token", "jwks", "userinfo"]);
    let values: Vec<Option<&str>> = gates.iter().map(|(_, value)| value.as_deref()).collect();
    assert_eq!(
        values,
        [
            Some("token-0"),
            Some("token-1"),
            Some("token-2"),
            Some("token-3")
        ],
        "a fresh value on every call, replacing the fixed header"
    );
}

#[tokio::test]
async fn a_source_that_fails_stops_the_call() {
    let fake = Fake::start().await;
    let config = fake.config().header_source(|| async {
        Err::<Vec<(String, Secret)>, _>(Error::HeaderSource("no ID token yet".into()))
    });
    let result = Client::discover(config).await;
    assert!(matches!(result, Err(Error::HeaderSource(_))));
    assert_eq!(fake.knobs().discoveries, 0);
}

fn document(fake: &Fake, issuer: &str) -> String {
    serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{}/authorize", fake.issuer),
        "token_endpoint": format!("{}/token", fake.issuer),
        "jwks_uri": format!("{}/jwks", fake.issuer),
        "code_challenge_methods_supported": ["S256"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "authorization_response_iss_parameter_supported": true,
    })
    .to_string()
}

#[tokio::test]
async fn metadata_kept_by_the_application_signs_in_without_discovery() {
    let fake = Fake::start().await;
    let metadata = ProviderMetadata::from_json(&document(&fake, &fake.issuer)).unwrap();
    let client = Client::with_metadata(fake.config(), metadata).unwrap();
    let request = client
        .authorization_request(AuthorizationOptions::default())
        .unwrap();
    let answer = fake.authorize(request.url());
    let tokens = client
        .finish_sign_in(
            request.pending(),
            &CallbackParams::from_query(&answer).unwrap(),
        )
        .await
        .unwrap();
    assert!(tokens.id_token_claims().is_some());
    assert_eq!(fake.knobs().discoveries, 0, "nothing was discovered");
}

#[tokio::test]
async fn metadata_of_another_issuer_or_with_plain_http_is_refused() {
    let fake = Fake::start().await;
    let other = ProviderMetadata::from_json(&document(&fake, "https://evil.example")).unwrap();
    assert!(matches!(
        Client::with_metadata(fake.config(), other),
        Err(Error::Discovery(_))
    ));
    let mut plain: serde_json::Value =
        serde_json::from_str(&document(&fake, &fake.issuer)).unwrap();
    plain["token_endpoint"] = "http://id.example/token".into();
    let plain = ProviderMetadata::from_json(&plain.to_string()).unwrap();
    assert!(matches!(
        Client::with_metadata(fake.config(), plain),
        Err(Error::Discovery(_))
    ));
    assert!(matches!(
        ProviderMetadata::from_json("{"),
        Err(Error::Discovery(_))
    ));
}
