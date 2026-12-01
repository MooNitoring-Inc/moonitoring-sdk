//! The HTTP calls to the issuer: small JSON answers, read with a size limit, never following redirects.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use url::Url;

use crate::{Error, Secret};

/// The largest answer read from the issuer: discovery, JWKS, tokens and userinfo are a few kilobytes.
const MAX_BODY_BYTES: usize = 256 * 1024;

/// The identity this client gives in `User-Agent`.
const USER_AGENT: &str = concat!("moonitoring-auth-rust/", env!("CARGO_PKG_VERSION"));

/// The HTTP client: rustls, a timeout, and no redirect, so that a code or a token is never sent on to a host that
/// was not named.
pub(crate) fn build(
    timeout: Duration,
    extra: &[(String, Secret)],
) -> Result<reqwest::Client, Error> {
    let mut headers = reqwest::header::HeaderMap::new();
    for (name, value) in extra {
        let name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| Error::Configuration("a header name is not valid".into()))?;
        let mut value = reqwest::header::HeaderValue::from_str(value.expose())
            .map_err(|_| Error::Configuration("a header value is not valid".into()))?;
        value.set_sensitive(true);
        headers.append(name, value);
    }
    reqwest::Client::builder()
        .default_headers(headers)
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(USER_AGENT)
        .build()
        .map_err(|error| Error::Configuration(format!("the HTTP client: {error}")))
}

/// How a call authenticates.
pub(crate) enum Auth<'a> {
    /// No credentials.
    None,
    /// `Authorization: Bearer <token>`.
    Bearer(&'a Secret),
    /// `Authorization: Basic`, the client id and secret of a confidential client (RFC 6749, section 2.3.1).
    Basic(&'a str, &'a Secret),
}

/// An OAuth error answer (RFC 6749, section 5.2).
#[derive(Deserialize)]
struct OAuthError {
    error: String,
    #[serde(default)]
    error_description: Option<String>,
}

/// `GET url`, expecting JSON.
pub(crate) async fn get_json<T: DeserializeOwned>(
    http: &reqwest::Client,
    endpoint: &'static str,
    url: &Url,
    auth: Auth<'_>,
) -> Result<T, Error> {
    let request = authenticate(http.get(url.clone()), auth);
    let (status, body) = send(request, endpoint).await?;
    parse(endpoint, status, &body)
}

/// `POST url` with a form, expecting JSON, or nothing when `T` is `()`.
pub(crate) async fn post_form(
    http: &reqwest::Client,
    endpoint: &'static str,
    url: &Url,
    form: &[(&str, &str)],
    auth: Auth<'_>,
) -> Result<(u16, Vec<u8>), Error> {
    let request = authenticate(http.post(url.clone()).form(form), auth);
    send(request, endpoint).await
}

/// Reads a JSON answer, or the OAuth error it carries.
pub(crate) fn parse<T: DeserializeOwned>(
    endpoint: &'static str,
    status: u16,
    body: &[u8],
) -> Result<T, Error> {
    if !(200..300).contains(&status) {
        return Err(error_of(endpoint, status, body));
    }
    serde_json::from_slice(body).map_err(|error| Error::InvalidResponse {
        endpoint,
        detail: error.to_string(),
    })
}

/// The error an answer with a status other than 2xx means.
pub(crate) fn error_of(endpoint: &'static str, status: u16, body: &[u8]) -> Error {
    match serde_json::from_slice::<OAuthError>(body) {
        Ok(error) if is_error_code(&error.error) => Error::OAuth {
            error: error.error,
            description: error.error_description.map(|text| printable(&text)),
        },
        _ => Error::Status { endpoint, status },
    }
}

fn authenticate(request: reqwest::RequestBuilder, auth: Auth<'_>) -> reqwest::RequestBuilder {
    let request = request.header(reqwest::header::ACCEPT, "application/json");
    match auth {
        Auth::None => request,
        Auth::Bearer(token) => request.header(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {}", token.expose()),
        ),
        Auth::Basic(client_id, secret) => {
            // RFC 6749, section 2.3.1: each part is form-encoded before it is joined.
            let user = form_encode(client_id);
            let password = Secret::new(form_encode(secret.expose()));
            let credentials = Secret::new(STANDARD.encode(format!("{user}:{}", password.expose())));
            request.header(
                reqwest::header::AUTHORIZATION,
                format!("Basic {}", credentials.expose()),
            )
        }
    }
}

/// Sends the request and reads at most [`MAX_BODY_BYTES`] of its answer.
async fn send(
    request: reqwest::RequestBuilder,
    endpoint: &'static str,
) -> Result<(u16, Vec<u8>), Error> {
    let unreachable = |error: reqwest::Error| Error::Unreachable {
        endpoint,
        detail: error.without_url().to_string(),
    };
    let mut response = request.send().await.map_err(unreachable)?;
    let status = response.status().as_u16();
    if response
        .content_length()
        .is_some_and(|length| length > MAX_BODY_BYTES as u64)
    {
        return Err(too_large(endpoint));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(unreachable)? {
        if body.len() + chunk.len() > MAX_BODY_BYTES {
            return Err(too_large(endpoint));
        }
        body.extend_from_slice(&chunk);
    }
    Ok((status, body))
}

fn too_large(endpoint: &'static str) -> Error {
    Error::InvalidResponse {
        endpoint,
        detail: "the answer is larger than allowed".into(),
    }
}

/// `application/x-www-form-urlencoded` encoding of one value.
fn form_encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

/// Whether `code` is an OAuth error code: printable ASCII without `"` or `\` (RFC 6749, appendix A.7).
pub(crate) fn is_error_code(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= 128
        && code
            .bytes()
            .all(|byte| (0x20..=0x7e).contains(&byte) && byte != b'"' && byte != b'\\')
}

/// A server's text, cut short and without control characters, before it enters an error message.
pub(crate) fn printable(text: &str) -> String {
    text.chars()
        .filter(|character| !character.is_control())
        .take(300)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_oauth_error_is_read_and_anything_else_is_a_status() {
        let error = error_of(
            "token",
            400,
            br#"{"error":"invalid_grant","error_description":"expired\n"}"#,
        );
        assert!(matches!(
            error,
            Error::OAuth { ref error, ref description }
                if error == "invalid_grant" && description.as_deref() == Some("expired")
        ));
        assert!(matches!(
            error_of("token", 502, b"<html>"),
            Error::Status { status: 502, .. }
        ));
        assert!(matches!(
            error_of("token", 400, br#"{"error":"bad\"code"}"#),
            Error::Status { .. }
        ));
    }
}
