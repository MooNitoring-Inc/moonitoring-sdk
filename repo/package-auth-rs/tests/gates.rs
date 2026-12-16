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
    assert_eq!(paths, ["discovery", "jwks", "token", "userinfo"]);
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

/// The header names every package of the SDK accepts and refuses.
fn header_names(kind: &str) -> Vec<String> {
    let names: serde_json::Value =
        serde_json::from_str(include_str!("../../../testdata/headers.json")).unwrap();
    names[kind]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap().to_string())
        .collect()
}

/// A source that gives the header `name`.
fn source_of(name: &str) -> impl moonitoring_auth::HeaderSource + 'static {
    let name = name.to_string();
    move || {
        let name = name.clone();
        async move { Ok::<_, Error>(vec![(name, Secret::new("x"))]) }
    }
}

fn names_proxy_authorization(result: Result<Client, Error>, name: &str) {
    match result {
        Err(Error::Configuration(message)) => {
            assert!(message.contains("Proxy-Authorization"), "{message}")
        }
        other => panic!("{name}: expected a configuration error, got {other:?}"),
    }
}

#[tokio::test]
async fn the_headers_the_client_sets_itself_are_refused_fixed_or_from_the_source() {
    let fake = Fake::start().await;
    for name in header_names("refused") {
        let fixed = Client::discover(fake.config().header(name.clone(), Secret::new("x"))).await;
        names_proxy_authorization(fixed, &name);
        let source = Client::discover(fake.config().header_source(source_of(&name))).await;
        names_proxy_authorization(source, &name);
    }
    assert_eq!(fake.knobs().discoveries, 0, "nothing was sent");
    for name in header_names("accepted") {
        let config = fake
            .config()
            .header(name.clone(), Secret::new("y"))
            .header_source(source_of(&name));
        assert!(Client::discover(config).await.is_ok(), "{name}");
    }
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
    let mut silent: serde_json::Value =
        serde_json::from_str(&document(&fake, &fake.issuer)).unwrap();
    silent["authorization_response_iss_parameter_supported"] = false.into();
    let announced_false = silent.to_string();
    silent
        .as_object_mut()
        .unwrap()
        .remove("authorization_response_iss_parameter_supported");
    for document in [announced_false, silent.to_string()] {
        let metadata = ProviderMetadata::from_json(&document).unwrap();
        assert!(
            matches!(
                Client::with_metadata(fake.config(), metadata),
                Err(Error::Discovery(_))
            ),
            "given metadata must announce iss"
        );
    }
}
