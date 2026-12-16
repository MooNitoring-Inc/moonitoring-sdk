//! Log in as: the sign-in of a member of staff as a person, whose code comes from the Console.

mod common;

use common::{ActAsMode, Fake, ORGANIZATION, SESSION, STAFF, SUBJECT};
use moonitoring_auth::{
    ActAsError, AuthorizationOptions, CallbackParams, Client, ClientConfig, Error, Tokens,
};

fn config(fake: &Fake) -> ClientConfig {
    fake.config().act_as_endpoint(fake.act_as_endpoint())
}

async fn act_as(fake: &Fake) -> Result<Tokens, Error> {
    let client = Client::discover(config(fake)).await.unwrap();
    let request = client
        .authorization_request(
            AuthorizationOptions::default()
                .act_as(SESSION)
                .prompt("login")
                .param("ui_locales", "it"),
        )
        .unwrap();
    assert_eq!(request.pending().act_as_session(), Some(SESSION));
    assert!(request.pending().nonce().is_none());
    let answer = fake.authorize_act_as(request.url());
    client
        .finish_sign_in(request.pending(), &CallbackParams::from_query(&answer)?)
        .await
}

fn refusal(result: Result<Tokens, Error>) -> ActAsError {
    match result {
        Err(Error::ActAs(error)) => error,
        other => panic!("expected a Log in as refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn a_log_in_as_sign_in_gets_the_session_verified_and_no_refresh_token() {
    let fake = Fake::start().await;
    let tokens = act_as(&fake).await.unwrap();
    let act_as = tokens.act_as().expect("a Log in as session");
    assert_eq!(act_as.session(), SESSION);
    assert_eq!(act_as.subject(), SUBJECT);
    assert_eq!(act_as.actor(), STAFF);
    assert!(act_as.ends_at() > 0);
    assert!(tokens.refresh_token().is_none());
    assert!(tokens.id_token_claims().is_none());
    assert_eq!(tokens.active_organization(), Some(ORGANIZATION));
}

#[tokio::test]
async fn every_wrong_session_token_is_refused() {
    for (mode, expected) in [
        (ActAsMode::WithoutActAs, ActAsError::Missing),
        (ActAsMode::OtherSession, ActAsError::SessionMismatch),
        (ActAsMode::WrongSid, ActAsError::InvalidToken),
        (ActAsMode::NoActor, ActAsError::InvalidToken),
        (ActAsMode::WrongClient, ActAsError::InvalidToken),
        (ActAsMode::Expired, ActAsError::InvalidToken),
        (ActAsMode::SignedWithOtherKey, ActAsError::InvalidToken),
        (ActAsMode::WrongIssuer, ActAsError::InvalidToken),
        (ActAsMode::WrongAudience, ActAsError::InvalidToken),
        (ActAsMode::WrongOrganization, ActAsError::InvalidToken),
        (
            ActAsMode::OrganizationWithoutActive,
            ActAsError::InvalidToken,
        ),
        (
            ActAsMode::ActiveWithoutOrganization,
            ActAsError::InvalidToken,
        ),
    ] {
        let fake = Fake::start().await;
        fake.knobs().act_as = mode;
        assert_eq!(refusal(act_as(&fake).await), expected, "{mode:?}");
    }
}

#[tokio::test]
async fn a_persons_sign_in_never_accepts_the_token_of_a_session() {
    let fake = Fake::start().await;
    fake.knobs().answer_person_with_act_as = true;
    let client = Client::discover(config(&fake)).await.unwrap();
    let request = client
        .authorization_request(AuthorizationOptions::default())
        .unwrap();
    let answer = fake.authorize(request.url());
    let result = client
        .finish_sign_in(
            request.pending(),
            &CallbackParams::from_query(&answer).unwrap(),
        )
        .await;
    assert_eq!(refusal(result), ActAsError::Unexpected);
}

#[tokio::test]
async fn a_launch_needs_a_session_id_and_an_act_as_endpoint() {
    let fake = Fake::start().await;
    let client = Client::discover(config(&fake)).await.unwrap();
    for bad in [
        "",
        "not-a-session",
        "1b4e28ba-2fa1-41d2-883f-0016d3cca427/../x",
    ] {
        let result = client.authorization_request(AuthorizationOptions::default().act_as(bad));
        assert!(
            matches!(result, Err(Error::ActAs(ActAsError::InvalidSession))),
            "{bad}"
        );
    }
    let without = fake.client().await;
    let result = without.authorization_request(AuthorizationOptions::default().act_as(SESSION));
    assert!(matches!(result, Err(Error::Configuration(_))));
}

#[tokio::test]
async fn the_act_as_endpoint_must_be_https() {
    let fake = Fake::start().await;
    let result = Client::discover(
        fake.config()
            .act_as_endpoint("http://console.example/act-as/authorize"),
    )
    .await;
    assert!(matches!(result, Err(Error::Configuration(_))));
    let result = Client::discover(fake.config().act_as_endpoint("not a url")).await;
    assert!(matches!(result, Err(Error::Configuration(_))));
}

#[tokio::test]
async fn ending_the_session_revokes_its_access_token() {
    let fake = Fake::start().await;
    let tokens = act_as(&fake).await.unwrap();
    let client = Client::discover(config(&fake)).await.unwrap();
    client
        .revoke(
            tokens.access_token(),
            moonitoring_auth::TokenTypeHint::AccessToken,
        )
        .await
        .unwrap();
    assert_eq!(
        fake.knobs().revoked,
        [tokens.access_token().expose().to_string()]
    );
}

#[tokio::test]
async fn a_renewal_answered_with_the_token_of_a_session_is_refused() {
    let fake = Fake::start().await;
    let client = fake.client().await;
    fake.knobs().answer_person_with_act_as = true;
    let result = client
        .refresh(&moonitoring_auth::Secret::new("refresh-0"))
        .await;
    assert_eq!(refusal(result), ActAsError::Unexpected);
}

#[tokio::test]
async fn a_person_with_no_organization_can_be_logged_in_as() {
    let fake = Fake::start().await;
    fake.knobs().act_as = ActAsMode::NoOrganization;
    let tokens = act_as(&fake).await.unwrap();
    assert_eq!(tokens.active_organization(), None);
    assert_eq!(tokens.subject(), Some(SUBJECT));
    assert_eq!(tokens.act_as().unwrap().actor(), STAFF);
}
