//! Every answer a sign-in must refuse.

mod common;

use common::{Fake, IdTokenMode};
use moonitoring_auth::{
    AuthorizationOptions, CallbackError, CallbackParams, Error, IdTokenError, PendingAuthorization,
    Secret,
};

/// Signs in with the fake set to `mode`, rewriting the browser's answer with `rewrite`.
async fn sign_in_with(
    mode: IdTokenMode,
    iss_supported: bool,
    rewrite: impl FnOnce(String) -> String,
) -> Result<moonitoring_auth::Tokens, Error> {
    let fake = Fake::start().await;
    fake.knobs().id_token = mode;
    fake.knobs().iss_supported = iss_supported;
    let client = fake.client().await;
    let request = client
        .authorization_request(AuthorizationOptions::default())
        .unwrap();
    let answer = rewrite(fake.authorize(request.url()));
    let callback = CallbackParams::from_query(&answer)?;
    client.finish_sign_in(request.pending(), &callback).await
}

fn replace_param(query: &str, name: &str, value: &str) -> String {
    url::form_urlencoded::parse(query.as_bytes())
        .map(|(key, old)| {
            let value = if key == name {
                value.to_string()
            } else {
                old.into_owned()
            };
            format!(
                "{key}={}",
                url::form_urlencoded::byte_serialize(value.as_bytes()).collect::<String>()
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn drop_param(query: &str, name: &str) -> String {
    query
        .split('&')
        .filter(|pair| !pair.starts_with(&format!("{name}=")))
        .collect::<Vec<_>>()
        .join("&")
}

fn id_token_error(result: Result<moonitoring_auth::Tokens, Error>) -> IdTokenError {
    match result {
        Err(Error::IdToken(error)) => error,
        other => panic!("expected an ID token refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn a_bad_state_is_refused() {
    let result = sign_in_with(IdTokenMode::Good, true, |q| {
        replace_param(&q, "state", "forged")
    })
    .await;
    assert!(matches!(
        result,
        Err(Error::Callback(CallbackError::StateMismatch))
    ));
}

#[tokio::test]
async fn a_missing_state_is_refused() {
    let result = sign_in_with(IdTokenMode::Good, true, |q| drop_param(&q, "state")).await;
    assert!(matches!(
        result,
        Err(Error::Callback(CallbackError::MissingState))
    ));
}

#[tokio::test]
async fn an_issuer_mismatch_is_refused() {
    let result = sign_in_with(IdTokenMode::Good, true, |q| {
        replace_param(&q, "iss", "https://evil.example")
    })
    .await;
    assert!(matches!(
        result,
        Err(Error::Callback(CallbackError::IssuerMismatch))
    ));
}

#[tokio::test]
async fn a_missing_issuer_is_refused_when_the_issuer_announces_it() {
    let result = sign_in_with(IdTokenMode::Good, true, |q| drop_param(&q, "iss")).await;
    assert!(matches!(
        result,
        Err(Error::Callback(CallbackError::MissingIssuer))
    ));
    let accepted = sign_in_with(IdTokenMode::Good, false, |q| drop_param(&q, "iss")).await;
    assert!(
        accepted.is_ok(),
        "an issuer that does not announce iss may leave it out"
    );
}

#[tokio::test]
async fn a_repeated_parameter_is_refused() {
    let result = sign_in_with(IdTokenMode::Good, true, |q| format!("{q}&code=another")).await;
    assert!(matches!(
        result,
        Err(Error::Callback(CallbackError::DuplicateParameter(_)))
    ));
}

#[tokio::test]
async fn a_denied_sign_in_is_access_denied() {
    let result = sign_in_with(IdTokenMode::Good, true, |q| {
        format!("{}&error=access_denied", drop_param(&q, "code"))
    })
    .await;
    assert!(matches!(result, Err(Error::AccessDenied)));
}

#[tokio::test]
async fn a_wrong_verifier_is_refused_by_the_token_endpoint() {
    let fake = Fake::start().await;
    let client = fake.client().await;
    let request = client
        .authorization_request(AuthorizationOptions::default())
        .unwrap();
    let callback = CallbackParams::from_query(&fake.authorize(request.url())).unwrap();
    let pending = request.pending();
    let forged = PendingAuthorization::restore(
        pending.state().clone(),
        pending.nonce().cloned(),
        Secret::new("a-verifier-that-does-not-match-the-challenge-sent-x"),
        pending.redirect_uri(),
    );
    let result = client.finish_sign_in(&forged, &callback).await;
    assert!(matches!(result, Err(Error::OAuth(ref error)) if error.error() == "invalid_grant"));
}

#[tokio::test]
async fn a_nonce_mismatch_is_refused() {
    let error = id_token_error(sign_in_with(IdTokenMode::WrongNonce, true, |q| q).await);
    assert_eq!(error, IdTokenError::NonceMismatch);
}

#[tokio::test]
async fn a_missing_nonce_is_refused() {
    let error = id_token_error(sign_in_with(IdTokenMode::NoNonce, true, |q| q).await);
    assert_eq!(error, IdTokenError::MissingNonce);
}

#[tokio::test]
async fn an_expired_id_token_is_refused() {
    let error = id_token_error(sign_in_with(IdTokenMode::Expired, true, |q| q).await);
    assert_eq!(error, IdTokenError::Expired);
}

#[tokio::test]
async fn an_id_token_not_valid_yet_is_refused() {
    let error = id_token_error(sign_in_with(IdTokenMode::NotYetValid, true, |q| q).await);
    assert_eq!(error, IdTokenError::NotYetValid);
}

#[tokio::test]
async fn a_wrong_audience_is_refused() {
    let error = id_token_error(sign_in_with(IdTokenMode::WrongAudience, true, |q| q).await);
    assert_eq!(error, IdTokenError::AudienceMismatch);
}

#[tokio::test]
async fn several_audiences_without_azp_are_refused() {
    let error =
        id_token_error(sign_in_with(IdTokenMode::ManyAudiencesWithoutAzp, true, |q| q).await);
    assert_eq!(error, IdTokenError::AuthorizedPartyMismatch);
}

#[tokio::test]
async fn an_id_token_of_another_issuer_is_refused() {
    let error = id_token_error(sign_in_with(IdTokenMode::WrongIssuer, true, |q| q).await);
    assert_eq!(error, IdTokenError::IssuerMismatch);
}

#[tokio::test]
async fn an_id_token_without_iat_is_refused() {
    let error = id_token_error(sign_in_with(IdTokenMode::NoIssuedAt, true, |q| q).await);
    assert_eq!(error, IdTokenError::MissingClaim("iat".into()));
}

#[tokio::test]
async fn a_forged_signature_is_refused() {
    let error = id_token_error(sign_in_with(IdTokenMode::SignedWithOtherKey, true, |q| q).await);
    assert_eq!(error, IdTokenError::BadSignature);
}

#[tokio::test]
async fn alg_none_and_shared_secrets_are_refused() {
    let error = id_token_error(sign_in_with(IdTokenMode::AlgNone, true, |q| q).await);
    assert!(matches!(error, IdTokenError::UnsupportedAlgorithm(_)));
    let error =
        id_token_error(sign_in_with(IdTokenMode::SignedWithSharedSecret, true, |q| q).await);
    assert!(matches!(error, IdTokenError::UnsupportedAlgorithm(_)));
}

#[tokio::test]
async fn a_sign_in_with_openid_requires_an_id_token() {
    let error = id_token_error(sign_in_with(IdTokenMode::None, true, |q| q).await);
    assert_eq!(error, IdTokenError::Missing);
}
