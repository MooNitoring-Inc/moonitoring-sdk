//! The answer the browser brings back to the redirect URI, and its checks.

use std::collections::HashMap;

use url::Url;

use crate::http::{is_error_code, printable};
use crate::{CallbackError, Error, OAuthError, PendingAuthorization, ProviderMetadata, Secret};

/// The parameters of the redirect: a `code` or an `error`, the `state`, and the `iss` of RFC 9207.
#[derive(Clone)]
pub struct CallbackParams {
    code: Option<Secret>,
    state: Option<String>,
    iss: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

impl CallbackParams {
    /// Reads the query string of the redirect (without the `?`). A parameter that appears twice is refused.
    pub fn from_query(query: &str) -> Result<Self, Error> {
        let mut values: HashMap<String, String> = HashMap::new();
        for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
            let name = name.into_owned();
            if values.contains_key(&name) {
                return Err(CallbackError::DuplicateParameter(name).into());
            }
            values.insert(name, value.into_owned());
        }
        Ok(Self {
            code: values.remove("code").map(Secret::new),
            state: values.remove("state"),
            iss: values.remove("iss"),
            error: values.remove("error"),
            error_description: values.remove("error_description"),
        })
    }

    /// Reads the parameters of the redirect's full address.
    pub fn from_url(url: &Url) -> Result<Self, Error> {
        Self::from_query(url.query().unwrap_or(""))
    }
}

impl std::fmt::Debug for CallbackParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallbackParams")
            .field("iss", &self.iss)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// Checks the answer against the pending sign-in and returns its code:
///
/// 1. the `state` is the one sent, compared in constant time;
/// 2. the `iss`, when present, is the issuer, and it must be present when the issuer announces it (RFC 9207),
///    except in the answer of a Log in as sign-in, which the Console gives without one;
/// 3. an `error` ends the sign-in, `access_denied` as [`Error::AccessDenied`];
/// 4. a `code` is present.
pub(crate) fn check(
    pending: &PendingAuthorization,
    params: &CallbackParams,
    metadata: &ProviderMetadata,
) -> Result<Secret, Error> {
    let state = params.state.as_deref().ok_or(CallbackError::MissingState)?;
    if !pending.state().matches(state) {
        return Err(CallbackError::StateMismatch.into());
    }
    match params.iss.as_deref() {
        Some(iss) if iss != metadata.issuer() => return Err(CallbackError::IssuerMismatch.into()),
        None if metadata.authorization_response_iss_parameter_supported()
            && pending.act_as_session().is_none() =>
        {
            return Err(CallbackError::MissingIssuer.into());
        }
        _ => {}
    }
    if let Some(error) = &params.error {
        return Err(match error.as_str() {
            "access_denied" => Error::AccessDenied,
            code => Error::OAuth(Box::new(OAuthError {
                error: if is_error_code(code) {
                    code.to_string()
                } else {
                    "invalid_error_code".into()
                },
                description: params.error_description.as_deref().map(printable),
                refusal: None,
                reason: None,
                organization: None,
                status: None,
            })),
        });
    }
    match &params.code {
        Some(code) if !code.expose().is_empty() => Ok(code.clone()),
        _ => Err(CallbackError::MissingCode.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata(iss_supported: bool) -> ProviderMetadata {
        serde_json::from_value(serde_json::json!({
            "issuer": "https://id.example",
            "authorization_endpoint": "https://id.example/authorize",
            "token_endpoint": "https://id.example/token",
            "authorization_response_iss_parameter_supported": iss_supported,
        }))
        .unwrap()
    }

    fn pending() -> PendingAuthorization {
        PendingAuthorization::restore(
            Secret::new("the-state"),
            None,
            Secret::new("verifier"),
            "https://app.example/callback",
        )
    }

    fn check_query(query: &str, iss_supported: bool) -> Result<Secret, Error> {
        check(
            &pending(),
            &CallbackParams::from_query(query)?,
            &metadata(iss_supported),
        )
    }

    #[test]
    fn a_good_answer_gives_its_code() {
        let code =
            check_query("code=c1&state=the-state&iss=https%3A%2F%2Fid.example", true).unwrap();
        assert_eq!(code.expose(), "c1");
        assert!(check_query("code=c1&state=the-state", false).is_ok());
    }

    #[test]
    fn a_wrong_or_missing_state_is_refused() {
        assert!(matches!(
            check_query("code=c1&state=another", false),
            Err(Error::Callback(CallbackError::StateMismatch))
        ));
        assert!(matches!(
            check_query("code=c1", false),
            Err(Error::Callback(CallbackError::MissingState))
        ));
        assert!(matches!(
            check_query("code=c1&state=the-state&state=the-state", false),
            Err(Error::Callback(CallbackError::DuplicateParameter(_)))
        ));
    }

    #[test]
    fn another_issuer_or_a_missing_announced_issuer_is_refused() {
        assert!(matches!(
            check_query(
                "code=c1&state=the-state&iss=https%3A%2F%2Fevil.example",
                false
            ),
            Err(Error::Callback(CallbackError::IssuerMismatch))
        ));
        assert!(matches!(
            check_query("code=c1&state=the-state", true),
            Err(Error::Callback(CallbackError::MissingIssuer))
        ));
    }

    #[test]
    fn the_console_answers_a_log_in_as_sign_in_without_an_issuer_but_never_with_another() {
        let pending = pending().for_act_as("1b4e28ba-2fa1-41d2-883f-0016d3cca427");
        let check_act_as = |query: &str| {
            check(
                &pending,
                &CallbackParams::from_query(query).unwrap(),
                &metadata(true),
            )
        };
        assert!(check_act_as("code=c1&state=the-state").is_ok());
        assert!(matches!(
            check_act_as("code=c1&state=the-state&iss=https%3A%2F%2Fevil.example"),
            Err(Error::Callback(CallbackError::IssuerMismatch))
        ));
        assert!(matches!(
            check_act_as("code=c1&state=another"),
            Err(Error::Callback(CallbackError::StateMismatch))
        ));
    }

    #[test]
    fn errors_end_the_sign_in() {
        assert!(matches!(
            check_query("error=access_denied&state=the-state", false),
            Err(Error::AccessDenied)
        ));
        assert!(matches!(
            check_query("error=server_error&state=the-state", false),
            Err(Error::OAuth(ref error)) if error.error() == "server_error" && error.status().is_none()
        ));
        assert!(matches!(
            check_query("state=the-state", false),
            Err(Error::Callback(CallbackError::MissingCode))
        ));
    }
}
