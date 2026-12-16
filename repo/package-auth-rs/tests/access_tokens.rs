//! An app that asks for Organization access only: no scope, no ID token, the person read from the verified access
//! token, as `testdata/access-tokens.json` says for every package.

mod common;

use common::{Fake, ORGANIZATION, SUBJECT, access_token_case};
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
        match case["expect"].as_str().unwrap() {
            "subject" => {
                let tokens = result.unwrap_or_else(|error| panic!("{name}: {error:?}"));
                assert_eq!(tokens.subject(), case["subject"].as_str(), "{name}");
                assert!(tokens.id_token_claims().is_none(), "{name}");
            }
            "invalid" => assert!(
                matches!(result, Err(Error::InvalidAccessToken)),
                "{name}: {result:?}"
            ),
            "unverified" => {
                let tokens = result.unwrap_or_else(|error| panic!("{name}: {error:?}"));
                assert_eq!(tokens.subject(), None, "{name}");
            }
            other => panic!("{name}: unknown expectation {other}"),
        }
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
