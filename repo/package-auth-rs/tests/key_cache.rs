//! The issuer's keys, kept as `testdata/key-cache.json` says for every package: fetched before a grant when they
//! are old, the last good ones used when a fetch fails, an unknown key of a grant fetched once more, and a failed
//! fetch after a grant carrying the rotated refresh token.

mod common;

use std::time::Duration;

use common::{
    CLIENT_ID, Fake, ISSUER_KEY, KeysMode, ORGANIZATION, OTHER_KEY, SUBJECT, access_token_case,
};
use moonitoring_auth::{
    AuthorizationOptions, CallbackParams, Client, ClientConfig, Error, IdTokenError, Secret,
};
use serde_json::{Value, json};

const SCENARIOS: &str = include_str!("../../../testdata/key-cache.json");

fn keys_mode(name: &str) -> KeysMode {
    match name {
        "ok" => KeysMode::Ok,
        "ok_old" => KeysMode::OkOld,
        "ok_new" => KeysMode::OkNew,
        "503" => KeysMode::Status503,
        "429" => KeysMode::Status429,
        "401" => KeysMode::Status401,
        "timeout" => KeysMode::Timeout,
        "unreachable" => KeysMode::Unreachable,
        other => panic!("unknown keys endpoint {other}"),
    }
}

fn config(fake: &Fake, scenario: &Value) -> ClientConfig {
    let mut config = fake.config().timeout(Duration::from_secs(1));
    if scenario["cache"] == "stale" {
        config = config.keys_max_age(Duration::ZERO);
    }
    if scenario["max_stale"] == "zero" {
        config = config.keys_max_stale(Duration::ZERO);
    }
    if scenario["no_id_token"] == true {
        config = config.scopes(Vec::<String>::new());
    }
    config
}

/// The access token of an app without an ID token, signed with `key`.
fn access_token(fake: &Fake, key: &str) -> (String, Option<String>) {
    let case = if key == "new-key" {
        json!({ "claims": {}, "active_organization": ORGANIZATION, "signed_by": "other", "kid": "new-key" })
    } else {
        json!({ "claims": {}, "active_organization": ORGANIZATION })
    };
    access_token_case(fake, &case)
}

/// An ID token for this client that the application holds, signed with `key`.
fn held_id_token(fake: &Fake, key: &str) -> Secret {
    let now = common::now();
    let claims = json!({ "iss": fake.issuer, "sub": SUBJECT, "aud": CLIENT_ID, "iat": now, "exp": now + 300 });
    Secret::new(if key == "new-key" {
        common::sign(&claims, OTHER_KEY, "new-key")
    } else {
        common::sign(&claims, ISSUER_KEY, "issuer-key")
    })
}

/// What one refresh or verification gave.
enum Outcome {
    Verified,
    KeysUnavailable { rotated: Option<String> },
    UnknownKey,
}

fn outcome<T: std::fmt::Debug>(name: &str, result: Result<T, Error>) -> Outcome {
    match result {
        Ok(_) => Outcome::Verified,
        Err(Error::KeysUnavailable { refresh_token, .. }) => Outcome::KeysUnavailable {
            rotated: refresh_token.map(|token| token.secret().expose().to_string()),
        },
        Err(Error::IdToken(IdTokenError::UnknownKey)) => Outcome::UnknownKey,
        Err(other) => panic!("{name}: unexpected {other:?}"),
    }
}

#[tokio::test]
async fn every_shared_key_scenario_is_kept_the_same_way() {
    let fixture: Value = serde_json::from_str(SCENARIOS).unwrap();
    for scenario in fixture["scenarios"].as_array().unwrap() {
        let name = scenario["name"].as_str().unwrap();
        let expect = &scenario["expect"];
        let verify = scenario["path"] == "verify";
        let no_id_token = scenario["no_id_token"] == true;
        let token_key = scenario["token_key"].as_str().unwrap();
        let fake = Fake::start().await;
        if no_id_token {
            let answer = access_token(&fake, "issuer-key");
            fake.knobs().access_token = Some(answer);
        }
        let client = Client::discover(config(&fake, scenario)).await.unwrap();

        // The cache as the scenario says: filled by a sign-in, or never.
        let mut refresh_token = Secret::new("refresh-0");
        if scenario["cache"] != "empty" {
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
                .unwrap_or_else(|error| panic!("{name}: the sign-in: {error:?}"));
            refresh_token = tokens.refresh_token().unwrap().clone();
        }

        fake.knobs().keys = keys_mode(scenario["keys_endpoint"].as_str().unwrap());
        if no_id_token {
            let answer = access_token(&fake, token_key);
            fake.knobs().access_token = Some(answer);
        } else {
            fake.knobs().sign_with_new_key = token_key == "new-key";
        }
        fake.knobs().grants = 0;

        let times = scenario["times"].as_u64().unwrap_or(1);
        let mut calls = Vec::new();
        for time in 0..times {
            fake.knobs().keys_calls = 0;
            let sent = refresh_token.expose().to_string();
            let result = if verify {
                outcome(
                    name,
                    client
                        .verify_id_token(&held_id_token(&fake, token_key), None)
                        .await,
                )
            } else {
                let result = client.refresh(&refresh_token).await;
                if let Ok(tokens) = &result {
                    refresh_token = tokens.refresh_token().unwrap().clone();
                }
                outcome(name, result)
            };
            calls.push(fake.knobs().keys_calls);
            if time > 0 {
                continue;
            }
            match (expect["result"].as_str().unwrap(), result) {
                ("verified", Outcome::Verified) | ("unknown_key", Outcome::UnknownKey) => {}
                ("keys_unavailable", Outcome::KeysUnavailable { rotated }) => assert_eq!(
                    rotated.is_some_and(|rotated| rotated != sent),
                    expect["refresh_token_in_error"] == true,
                    "{name}: the refresh token in the error"
                ),
                (expected, _) => panic!("{name}: expected {expected}"),
            }
        }
        if !verify {
            assert_eq!(
                fake.knobs().grants > 0,
                expect["grant_sent"] == true,
                "{name}: the grant"
            );
        }
        assert_eq!(
            u64::from(calls[0]),
            expect["keys_calls"].as_u64().unwrap(),
            "{name}: the calls to the keys endpoint"
        );
        if let Some(after) = expect.get("keys_calls_after") {
            let later: u32 = calls[1..].iter().sum();
            assert_eq!(
                u64::from(later),
                after.as_u64().unwrap(),
                "{name}: the later calls"
            );
        }
    }
}

#[tokio::test]
async fn callers_that_ask_together_share_one_fetch() {
    let fake = Fake::start().await;
    let client = Client::discover(fake.config().keys_max_age(Duration::ZERO))
        .await
        .unwrap();
    let token = held_id_token(&fake, "issuer-key");
    fake.knobs().keys_calls = 0;
    let (first, second, third) = tokio::join!(
        client.verify_id_token(&token, None),
        client.verify_id_token(&token, None),
        client.verify_id_token(&token, None),
    );
    assert!(first.is_ok() && second.is_ok() && third.is_ok());
    assert_eq!(fake.knobs().keys_calls, 1, "one fetch for the three");
}

#[cfg(feature = "web")]
#[tokio::test]
async fn a_web_session_keeps_the_rotated_refresh_token_and_renews_at_the_next_request() {
    use moonitoring_auth::{CookieSealer, WebSession};
    let fake = Fake::start().await;
    let client = Client::discover(fake.config().keys_max_age(Duration::ZERO))
        .await
        .unwrap();
    let sealer = CookieSealer::new(&[3; 32]).unwrap();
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
    let session = WebSession::from_sign_in(&tokens).unwrap();

    // The keys endpoint fails and the issuer has moved to a key the cache does not hold.
    fake.knobs().keys = KeysMode::Status503;
    fake.knobs().sign_with_new_key = true;
    let refused = client.refresh(session.refresh_token().unwrap()).await;
    let Err(Error::KeysUnavailable {
        refresh_token: Some(rotated),
        ..
    }) = refused
    else {
        panic!("expected the keys unavailable with the refresh token, got {refused:?}");
    };
    assert!(!format!("{rotated:?}").contains("refresh-1"));
    let kept = sealer
        .open_session(
            &sealer
                .seal_session(&session.keep_rotated_refresh_token(&rotated))
                .unwrap(),
        )
        .unwrap();
    assert_eq!(kept.refresh_token().unwrap().expose(), "refresh-1");
    assert!(
        kept.needs_refresh(Duration::ZERO),
        "renewed at the next request"
    );

    // The keys endpoint answers again: the next request renews with the kept refresh token.
    fake.knobs().keys = KeysMode::Ok;
    let renewed = client.refresh(kept.refresh_token().unwrap()).await.unwrap();
    let renewed = kept.refreshed(&renewed).unwrap();
    assert_eq!(renewed.refresh_token().unwrap().expose(), "refresh-2");
    assert_eq!(renewed.subject(), SUBJECT);
}

#[tokio::test]
async fn a_header_source_that_fails_at_the_key_fetch_comes_through_and_nothing_is_sent() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    let fake = Fake::start().await;
    let calls = Arc::new(AtomicU32::new(0));
    let source = {
        let calls = Arc::clone(&calls);
        move || {
            // The discovery passes; the next call, the key fetch, does not.
            let call = calls.fetch_add(1, Ordering::SeqCst);
            async move {
                if call == 0 {
                    Ok(Vec::new())
                } else {
                    Err(Error::HeaderSource("no ID token for the gate".into()))
                }
            }
        }
    };
    let client = Client::discover(fake.config().header_source(source))
        .await
        .unwrap();
    let result = client.refresh(&Secret::new("refresh-0")).await;
    assert!(matches!(result, Err(Error::HeaderSource(_))), "{result:?}");
    assert_eq!(fake.knobs().grants, 0, "the refresh token is not spent");
}
