//! An app that asks for Organization access only: no scope, no ID token, the person read from the verified access
//! token, as `testdata/access-tokens.json` says for every package.

mod common;

use common::{Fake, ORGANIZATION, OTHER_ORGANIZATION, SESSION, SUBJECT, access_token_case};
use moonitoring_auth::{AuthorizationOptions, CallbackParams, Client, Error, Tokens};
use serde_json::Value;

const CASES: &str = include_str!("../../../testdata/access-tokens.json");

async fn organization_only(fake: &Fake) -> Client {
    Client::discover(fake.config().scopes(Vec::<String>::new()))
        .await
        .unwrap()
}

async fn sign_in(fake: &Fake, client: &Client) -> Result<Tokens, Error> {
    let request = client
        .authorization_request(AuthorizationOptions::default())
        .unwrap();
    let answer = fake.authorize(request.url());
    client
        .finish_sign_in(request.pending(), &CallbackParams::from_query(&answer)?)
        .await
}

#[tokio::test]
async fn a_sign_in_without_scopes_sends_neither_scope_nor_nonce() {
    let fake = Fake::start().await;
    let client = organization_only(&fake).await;
    let request = client
        .authorization_request(AuthorizationOptions::default())
        .unwrap();
    let names: Vec<String> = request
        .url()
        .query_pairs()
        .map(|(name, _)| name.into_owned())
        .collect();
    assert!(
        !names.iter().any(|name| name == "scope" || name == "nonce"),
        "{names:?}"
    );
    assert!(request.pending().nonce().is_none());
    fake.authorize(request.url());
    assert_eq!(fake.knobs().scope_seen, Some(None));
}

#[tokio::test]
async fn every_shared_access_token_gives_the_subject_or_is_refused() {
    let fixture: Value = serde_json::from_str(CASES).unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let fake = Fake::start().await;
        let answer = access_token_case(&fake, case);
        fake.knobs().access_token = Some(answer);
        let client = organization_only(&fake).await;
        let result = sign_in(&fake, &client).await;
        check(name, "sign-in", case, result);
    }
}

#[tokio::test]
async fn a_renewal_checks_the_new_access_token_too() {
    let fake = Fake::start().await;
    let fixture: Value = serde_json::from_str(CASES).unwrap();
    let good = &fixture["cases"][0];
    let answer = access_token_case(&fake, good);
    fake.knobs().access_token = Some(answer);
    let client = organization_only(&fake).await;
    let tokens = sign_in(&fake, &client).await.unwrap();
    assert_eq!(tokens.subject(), Some(SUBJECT));
    assert_eq!(tokens.active_organization(), Some(ORGANIZATION));

    let renewed = client
        .refresh(tokens.refresh_token().unwrap())
        .await
        .unwrap();
    assert_eq!(renewed.subject(), Some(SUBJECT));

    let expired = fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "expired")
        .unwrap();
    let answer = access_token_case(&fake, expired);
    fake.knobs().access_token = Some(answer);
    let refused = client.refresh(renewed.refresh_token().unwrap()).await;
    assert!(
        matches!(refused, Err(Error::InvalidAccessToken)),
        "{refused:?}"
    );
}

/// What a case must give: the subject, a refusal, or nothing read.
fn check(name: &str, step: &str, case: &Value, result: Result<Tokens, Error>) {
    match case["expect"].as_str().unwrap() {
        "subject" => {
            let tokens = result.unwrap_or_else(|error| panic!("{name} at {step}: {error:?}"));
            assert_eq!(
                tokens.subject(),
                case["subject"].as_str(),
                "{name} at {step}"
            );
        }
        "invalid" => assert!(
            matches!(result, Err(Error::InvalidAccessToken)),
            "{name} at {step}: {result:?}"
        ),
        "unverified" => {
            let tokens = result.unwrap_or_else(|error| panic!("{name} at {step}: {error:?}"));
            assert_eq!(tokens.subject(), None, "{name} at {step}");
        }
        other => panic!("{name}: unknown expectation {other}"),
    }
}

#[tokio::test]
async fn every_shared_access_token_is_read_the_same_at_a_refresh_and_at_a_switch() {
    let fixture: Value = serde_json::from_str(CASES).unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        for step in ["refresh", "switch"] {
            let fake = Fake::start().await;
            let good = access_token_case(&fake, &fixture["cases"][0]);
            fake.knobs().access_token = Some(good);
            let client = organization_only(&fake).await;
            let tokens = sign_in(&fake, &client).await.unwrap();
            let answer = access_token_case(&fake, case);
            fake.knobs().access_token = Some(answer);
            let refresh_token = tokens.refresh_token().unwrap();
            let result = match step {
                "refresh" => client.refresh(refresh_token).await,
                _ => {
                    client
                        .switch_organization(refresh_token, OTHER_ORGANIZATION)
                        .await
                }
            };
            check(name, step, case, result);
        }
    }
}

#[tokio::test]
async fn every_shared_log_in_as_token_is_accepted_or_refused() {
    let fixture: Value = serde_json::from_str(CASES).unwrap();
    for case in fixture["act_as_cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let fake = Fake::start().await;
        let answer = access_token_case(&fake, case);
        fake.knobs().act_as_token = Some(answer);
        let client = Client::discover(fake.config().act_as_endpoint(fake.act_as_endpoint()))
            .await
            .unwrap();
        let request = client
            .authorization_request(AuthorizationOptions::default().act_as(SESSION))
            .unwrap();
        let answer = fake.authorize_act_as(request.url());
        let result = client
            .finish_sign_in(
                request.pending(),
                &CallbackParams::from_query(&answer).unwrap(),
            )
            .await;
        match case["expect"].as_str().unwrap() {
            "act_as" => {
                let tokens = result.unwrap_or_else(|error| panic!("{name}: {error:?}"));
                let act_as = tokens.act_as().unwrap();
                assert_eq!(Some(act_as.actor()), case["actor"].as_str(), "{name}");
                assert_eq!(act_as.subject(), SUBJECT, "{name}");
            }
            "invalid" => assert!(
                matches!(
                    result,
                    Err(Error::ActAs(moonitoring_auth::ActAsError::InvalidToken))
                ),
                "{name}: {result:?}"
            ),
            other => panic!("{name}: unknown expectation {other}"),
        }
    }
}
