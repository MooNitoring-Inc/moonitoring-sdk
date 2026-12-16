//! The active Organization: carried by the tokens, switched with a refresh, and refused with the issuer's reasons.

mod common;

use common::{Fake, ORGANIZATION, OTHER_ORGANIZATION};
use moonitoring_auth::{
    AuthorizationOptions, CallbackParams, Client, Error, OAuthErrorKind, Secret, Tokens,
};

async fn signed_in(fake: &Fake) -> (Client, Tokens) {
    let client = fake.client().await;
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
    (client, tokens)
}

#[tokio::test]
async fn the_tokens_carry_the_active_organization_and_a_switch_moves_them() {
    let fake = Fake::start().await;
    let (client, tokens) = signed_in(&fake).await;
    assert_eq!(tokens.active_organization(), Some(ORGANIZATION));

    let switched = client
        .switch_organization(tokens.refresh_token().unwrap(), OTHER_ORGANIZATION)
        .await
        .unwrap();
    assert_eq!(switched.active_organization(), Some(OTHER_ORGANIZATION));
    assert_eq!(switched.refresh_token().unwrap().expose(), "refresh-1");
    assert!(
        switched.id_token_claims().is_some(),
        "a new ID token is verified"
    );

    // A plain renewal names no Organization: the chain keeps its own.
    let renewed = client
        .refresh(switched.refresh_token().unwrap())
        .await
        .unwrap();
    assert_eq!(renewed.active_organization(), Some(OTHER_ORGANIZATION));
    assert_eq!(
        fake.knobs().switches,
        [Some(OTHER_ORGANIZATION.to_string()), None]
    );
}

#[tokio::test]
async fn a_person_with_several_organizations_who_chose_none_has_no_active_one() {
    let fake = Fake::start().await;
    fake.knobs().active_organization = None;
    let (_, tokens) = signed_in(&fake).await;
    assert_eq!(tokens.active_organization(), None);
}

#[tokio::test]
async fn a_refused_switch_says_why_and_the_old_refresh_token_still_works() {
    let fake = Fake::start().await;
    let (client, tokens) = signed_in(&fake).await;
    fake.knobs().refuse_switch = Some(("blocked".into(), Some("Only insurance brokers".into())));
    let refused = client
        .switch_organization(tokens.refresh_token().unwrap(), OTHER_ORGANIZATION)
        .await
        .unwrap_err();
    let error = refused.oauth().expect("a refusal of the issuer");
    assert_eq!(error.kind(), OAuthErrorKind::OrganizationNotAdmitted);
    assert_eq!(error.error(), "organization_not_admitted");
    assert_eq!(error.refusal(), Some("blocked"));
    assert_eq!(error.reason(), Some("Only insurance brokers"));
    assert_eq!(error.status(), Some(403));
    assert!(
        refused
            .to_string()
            .contains("organization_not_admitted (blocked)")
    );

    fake.knobs().refuse_switch = None;
    let renewed = client.refresh(tokens.refresh_token().unwrap()).await;
    assert!(renewed.is_ok(), "the session stays as it was");
}

#[tokio::test]
async fn an_organization_id_that_is_not_a_uuid_is_never_sent() {
    let fake = Fake::start().await;
    let (client, tokens) = signed_in(&fake).await;
    let ids: serde_json::Value =
        serde_json::from_str(include_str!("../../../testdata/organization-ids.json")).unwrap();
    for bad in ids["invalid"].as_array().unwrap() {
        let bad = bad.as_str().unwrap();
        let result = client
            .switch_organization(tokens.refresh_token().unwrap(), bad)
            .await;
        assert!(matches!(result, Err(Error::Configuration(_))), "{bad}");
    }
    assert!(fake.knobs().switches.is_empty());
    let mut refresh_token = tokens.refresh_token().unwrap().clone();
    for good in ids["valid"].as_array().unwrap() {
        let good = good.as_str().unwrap();
        let switched = client
            .switch_organization(&refresh_token, good)
            .await
            .unwrap();
        assert_eq!(switched.active_organization(), Some(good));
        refresh_token = switched.refresh_token().unwrap().clone();
    }
}

#[tokio::test]
async fn too_many_requests_carries_the_wait() {
    let fake = Fake::start().await;
    let client = fake.client().await;
    fake.knobs().too_many_requests = true;
    let result = client.refresh(&Secret::new("refresh-0")).await;
    match result {
        Err(Error::TooManyRequests {
            endpoint,
            retry_after,
        }) => {
            assert_eq!(endpoint, "token");
            assert_eq!(retry_after, Some(std::time::Duration::from_secs(7)));
        }
        other => panic!("expected too many requests, got {other:?}"),
    }
}
