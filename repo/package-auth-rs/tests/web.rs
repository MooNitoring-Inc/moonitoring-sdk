//! The sign-in of a web app's server: sealed cookies around the same flow.

#![cfg(feature = "web")]

mod common;

use std::time::Duration;

use common::{Fake, SUBJECT};
use moonitoring_auth::{
    ActAsError, AuthorizationOptions, CallbackParams, Client, CookieSealer, Error, TokenTypeHint,
    WebSession,
};

#[tokio::test]
async fn a_web_server_signs_in_keeps_the_session_sealed_and_refreshes_it() {
    let fake = Fake::start().await;
    let client = fake.client().await;
    let sealer = CookieSealer::new(&[3; 32]).unwrap();

    // /auth/login: the pending sign-in goes into a sealed cookie, the browser to the issuer.
    let request = client
        .authorization_request(AuthorizationOptions::default())
        .unwrap();
    let sign_in_cookie = sealer
        .seal_sign_in(request.pending(), "//evil.example")
        .unwrap();
    let answer = fake.authorize(request.url());

    // /auth/callback: the cookie is opened and the answer checked.
    let (pending, return_to) = sealer.open_sign_in(&sign_in_cookie).unwrap();
    assert_eq!(
        return_to, "/",
        "an open redirect never survives the sign-in"
    );
    let tokens = client
        .finish_sign_in(&pending, &CallbackParams::from_query(&answer).unwrap())
        .await
        .unwrap();
    let session = WebSession::from_sign_in(&tokens).unwrap();
    let session_cookie = sealer.seal_session(&session).unwrap();
    assert!(!session_cookie.contains("access-for"));
    assert!(sealer.open_sign_in(&session_cookie).is_none());

    // A later request: the session is opened and renewed before it expires.
    let opened = sealer.open_session(&session_cookie).unwrap();
    assert_eq!(opened.subject(), SUBJECT);
    assert!(opened.needs_refresh(Duration::from_secs(3600)));
    assert!(!opened.needs_refresh(Duration::from_secs(60)));
    let renewed = client
        .refresh(opened.refresh_token().unwrap())
        .await
        .unwrap();
    let opened = opened.refreshed(&renewed).unwrap();
    assert_eq!(opened.refresh_token().unwrap().expose(), "refresh-1");
    assert!(!format!("{opened:?}").contains("refresh-1"));
}

#[tokio::test]
async fn the_session_keeps_its_organization_through_a_switch_and_revokes_its_refresh_token() {
    let fake = Fake::start().await;
    let client = fake.client().await;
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
    assert_eq!(session.active_organization(), Some(common::ORGANIZATION));
    assert!(session.act_as().is_none() && !session.has_ended());

    let switched = client
        .switch_organization(session.refresh_token().unwrap(), common::OTHER_ORGANIZATION)
        .await
        .unwrap();
    let session = session.refreshed(&switched).unwrap();
    let opened = sealer
        .open_session(&sealer.seal_session(&session).unwrap())
        .unwrap();
    assert_eq!(
        opened.active_organization(),
        Some(common::OTHER_ORGANIZATION)
    );
    let (token, hint) = opened.revocation().unwrap();
    assert_eq!(token.expose(), "refresh-1");
    assert_eq!(hint, TokenTypeHint::RefreshToken);
}

#[tokio::test]
async fn a_log_in_as_session_names_who_acts_is_never_renewed_and_ends_by_revoking_its_access_token()
{
    let fake = Fake::start().await;
    let client = Client::discover(fake.config().act_as_endpoint(fake.act_as_endpoint()))
        .await
        .unwrap();
    let sealer = CookieSealer::new(&[3; 32]).unwrap();
    let request = client
        .authorization_request(AuthorizationOptions::default().act_as(common::SESSION))
        .unwrap();
    let sign_in_cookie = sealer.seal_sign_in(request.pending(), "/").unwrap();
    let answer = fake.authorize_act_as(request.url());
    let (pending, _) = sealer.open_sign_in(&sign_in_cookie).unwrap();
    assert_eq!(pending.act_as_session(), Some(common::SESSION));
    let tokens = client
        .finish_sign_in(&pending, &CallbackParams::from_query(&answer).unwrap())
        .await
        .unwrap();
    let session = WebSession::from_sign_in(&tokens).unwrap();
    let opened = sealer
        .open_session(&sealer.seal_session(&session).unwrap())
        .unwrap();
    assert_eq!(opened.subject(), SUBJECT);
    assert_eq!(opened.name(), None);
    assert_eq!(opened.active_organization(), Some(common::ORGANIZATION));
    let act_as = opened.act_as().unwrap();
    assert_eq!(act_as.actor(), common::STAFF);
    assert_eq!(act_as.session(), common::SESSION);
    assert_eq!(act_as.subject(), SUBJECT);
    assert!(!opened.has_ended());
    assert!(opened.refresh_token().is_none());
    assert!(matches!(
        opened.refreshed(&tokens),
        Err(Error::ActAs(ActAsError::Ended))
    ));
    let (token, hint) = opened.revocation().unwrap();
    assert_eq!(token.expose(), tokens.access_token().expose());
    assert_eq!(hint, TokenTypeHint::AccessToken);
}
