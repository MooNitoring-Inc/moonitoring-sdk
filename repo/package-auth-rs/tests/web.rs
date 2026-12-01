//! The sign-in of a web app's server: sealed cookies around the same flow.

#![cfg(feature = "web")]

mod common;

use std::time::Duration;

use common::{Fake, SUBJECT};
use moonitoring_auth::{AuthorizationOptions, CallbackParams, CookieSealer, WebSession};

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
