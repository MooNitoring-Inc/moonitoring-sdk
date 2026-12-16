//! The issuer's keys, kept as `testdata/key-cache.json` says for every package: fetched before a grant when they
//! are old, the last good ones used when a fetch fails, and a failed fetch after a grant carrying its tokens.

mod common;

use std::time::Duration;

use common::{Fake, KeysMode, ORGANIZATION, access_token_case};
use moonitoring_auth::{
    AuthorizationOptions, CallbackParams, Client, ClientConfig, Error, IdTokenError, Secret,
};
use serde_json::{Value, json};

const SCENARIOS: &str = include_str!("../../../testdata/key-cache.json");

fn keys_mode(name: &str) -> Option<KeysMode> {
    Some(match name {
        "ok" => KeysMode::Ok,
        "ok_old" => KeysMode::OkOld,
        "503" => KeysMode::Status503,
        "429" => KeysMode::Status429,
        "401" => KeysMode::Status401,
        "timeout" => KeysMode::Timeout,
        "unreachable" => return None,
        other => panic!("unknown keys endpoint {other}"),
    })
}

fn config(fake: &Fake, scenario: &Value) -> ClientConfig {
    let mut config = fake.config().timeout(Duration::from_secs(1));
    if scenario["cache"] == "stale" {
        config = config.keys_max_age(Duration::ZERO);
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

#[tokio::test]
async fn every_shared_key_scenario_is_kept_the_same_way() {
    let fixture: Value = serde_json::from_str(SCENARIOS).unwrap();
    for scenario in fixture["scenarios"].as_array().unwrap() {
        let name = scenario["name"].as_str().unwrap();
        let expect = &scenario["expect"];
        let fake = Fake::start().await;
        let no_id_token = scenario["no_id_token"] == true;
        if no_id_token {
            let answer = access_token(&fake, "issuer-key");
            fake.knobs().access_token = Some(answer);
        }
        let unreachable = keys_mode(scenario["keys_endpoint"].as_str().unwrap()).is_none();
        let empty = scenario["cache"] == "empty";
        if empty && unreachable {
            fake.knobs().keys_unreachable = true;
        }
        let client = Client::discover(config(&fake, scenario)).await.unwrap();

        // The cache as the scenario says: filled by a sign-in, or never.
        let mut refresh_token = Secret::new("refresh-0");
        if !empty {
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

        if let Some(mode) = keys_mode(scenario["keys_endpoint"].as_str().unwrap()) {
            fake.knobs().keys = mode;
        }
        let new_key = scenario["token_key"] == "new-key";
        if no_id_token {
            let answer = access_token(&fake, scenario["token_key"].as_str().unwrap());
            fake.knobs().access_token = Some(answer);
        } else {
            fake.knobs().sign_with_new_key = new_key;
        }
        fake.knobs().keys_calls = 0;
        fake.knobs().grants = 0;

        let result = client.refresh(&refresh_token).await;
        match expect["result"].as_str().unwrap() {
            "verified" => {
                let tokens = result.unwrap_or_else(|error| panic!("{name}: {error:?}"));
                assert!(tokens.subject().is_some(), "{name}: verified");
            }
            "keys_unavailable" => match result {
                Err(Error::KeysUnavailable { tokens, .. }) => {
                    let carried = tokens.map(|tokens| {
                        tokens.refresh_token().unwrap().expose() != refresh_token.expose()
                    });
                    assert_eq!(
                        carried.unwrap_or(false),
                        expect["tokens_in_error"] == true,
                        "{name}: the tokens in the error"
                    );
                }
                other => panic!("{name}: expected the keys unavailable, got {other:?}"),
            },
            "unknown_key" => assert!(
                matches!(
                    result,
                    Err(Error::IdToken(IdTokenError::UnknownKey)) | Err(Error::InvalidAccessToken)
                ),
                "{name}: {result:?}"
            ),
            other => panic!("{name}: unknown result {other}"),
        }
        let grants = fake.knobs().grants;
        assert_eq!(
            grants > 0,
            expect["grant_sent"] == true,
            "{name}: the grant"
        );
        if !unreachable {
            assert_eq!(
                u64::from(fake.knobs().keys_calls),
                expect["keys_calls"].as_u64().unwrap(),
                "{name}: the calls to the keys endpoint"
            );
        }
    }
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
        tokens: Some(rotated),
        ..
    }) = refused
    else {
        panic!("expected the keys unavailable with the tokens, got {refused:?}");
    };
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
    assert_eq!(renewed.subject(), common::SUBJECT);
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
