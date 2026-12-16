//! The HTTP calls to the issuer: small JSON answers, read with a size limit, never following redirects, each with
//! the headers of the application's source made just before it.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::de::DeserializeOwned;
use serde_json::Value;
use url::Url;

use crate::act_as::is_uuid;
use crate::config::SharedSource;
use crate::{Error, OAuthError, Secret};

/// The largest answer read from the issuer: discovery, JWKS, tokens and userinfo are a few kilobytes.
const MAX_BODY_BYTES: usize = 256 * 1024;

/// The identity this client gives in `User-Agent`.
const USER_AGENT: &str = concat!("moonitoring-auth-rust/", env!("CARGO_PKG_VERSION"));

/// The prefix of the type of a MooNitoring Problem Details (RFC 9457).
const PROBLEM_TYPE: &str = "urn:moonitoring:problem:";

/// The HTTP client of one issuer: rustls, a timeout, no redirect (so that a code or a token is never sent on to a
/// host that was not named), the fixed headers of the configuration and the application's header source.
pub(crate) struct Http {
    client: reqwest::Client,
    source: Option<SharedSource>,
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

/// An answer: its status, its `Retry-After` in seconds when it gave one, and its body.
pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) retry_after: Option<u64>,
    pub(crate) body: Vec<u8>,
}

impl Http {
    /// The client, with `extra` on every call and `source` made before each.
    pub(crate) fn build(
        timeout: Duration,
        extra: &[(String, Secret)],
        source: Option<SharedSource>,
    ) -> Result<Self, Error> {
        let mut headers = reqwest::header::HeaderMap::new();
        for (name, value) in extra {
            let (name, value) = header(name, value)?;
            headers.append(name, value);
        }
        let client = reqwest::Client::builder()
            .default_headers(headers)
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(USER_AGENT)
            .build()
            .map_err(|error| Error::Configuration(format!("the HTTP client: {error}")))?;
        Ok(Self { client, source })
    }

    /// `GET url`, expecting JSON.
    pub(crate) async fn get_json<T: DeserializeOwned>(
        &self,
        endpoint: &'static str,
        url: &Url,
        auth: Auth<'_>,
    ) -> Result<T, Error> {
        let request = self.prepare(self.client.get(url.clone()), auth).await?;
        let answer = send(request, endpoint).await?;
        parse(endpoint, &answer)
    }

    /// [`Http::get_json`] that may take at most `timeout`.
    pub(crate) async fn get_json_within<T: DeserializeOwned>(
        &self,
        endpoint: &'static str,
        url: &Url,
        auth: Auth<'_>,
        timeout: Duration,
    ) -> Result<T, Error> {
        let request = self
            .prepare(self.client.get(url.clone()).timeout(timeout), auth)
            .await?;
        let answer = send(request, endpoint).await?;
        parse(endpoint, &answer)
    }

    /// `POST url` with a form.
    pub(crate) async fn post_form(
        &self,
        endpoint: &'static str,
        url: &Url,
        form: &[(&str, &str)],
        auth: Auth<'_>,
    ) -> Result<Answer, Error> {
        let request = self
            .prepare(self.client.post(url.clone()).form(form), auth)
            .await?;
        send(request, endpoint).await
    }

    /// The request with `Accept`, its credentials and the source's headers, which replace any fixed one of the
    /// same name.
    async fn prepare(
        &self,
        request: reqwest::RequestBuilder,
        auth: Auth<'_>,
    ) -> Result<reqwest::RequestBuilder, Error> {
        let mut request = authenticate(request, auth);
        if let Some(SharedSource(source)) = &self.source {
            let mut made = reqwest::header::HeaderMap::new();
            for (name, value) in source.headers().await? {
                let (name, value) = header(&name, &value)?;
                made.append(name, value);
            }
            let (client, built) = request.build_split();
            let mut built = built.map_err(|error| {
                Error::Configuration(format!("a request: {}", error.without_url()))
            })?;
            for name in made.keys() {
                built.headers_mut().remove(name);
            }
            for (name, value) in made.iter() {
                built.headers_mut().append(name, value.clone());
            }
            request = reqwest::RequestBuilder::from_parts(client, built);
        }
        Ok(request)
    }
}

/// The headers the client sets itself, which neither a fixed header nor a source may set: a credential of the
/// issuer, and what frames the request.
const RESERVED_HEADERS: [&str; 4] = ["authorization", "host", "content-length", "content-type"];

/// A header of the configuration or of the source, its value marked sensitive. A header the client sets itself is
/// refused: a gate's credential goes in `Proxy-Authorization`.
fn header(
    name: &str,
    value: &Secret,
) -> Result<(reqwest::header::HeaderName, reqwest::header::HeaderValue), Error> {
    let name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| Error::Configuration("a header name is not valid".into()))?;
    if RESERVED_HEADERS.contains(&name.as_str()) {
        return Err(Error::Configuration(format!(
            "the header {name} is set by the client itself; a gate's credential goes in Proxy-Authorization"
        )));
    }
    let mut value = reqwest::header::HeaderValue::from_str(value.expose())
        .map_err(|_| Error::Configuration("a header value is not valid".into()))?;
    value.set_sensitive(true);
    Ok((name, value))
}

/// Reads a JSON answer, or the refusal it carries.
pub(crate) fn parse<T: DeserializeOwned>(
    endpoint: &'static str,
    answer: &Answer,
) -> Result<T, Error> {
    if !(200..300).contains(&answer.status) {
        return Err(error_of(endpoint, answer));
    }
    serde_json::from_slice(&answer.body).map_err(|error| Error::InvalidResponse {
        endpoint,
        detail: error.to_string(),
    })
}

/// The error an answer with a status other than 2xx means: too many requests; the issuer's own code, from an error
/// of RFC 6749 or a MooNitoring Problem Details; else the status alone.
pub(crate) fn error_of(endpoint: &'static str, answer: &Answer) -> Error {
    if answer.status == 429 {
        return Error::TooManyRequests {
            endpoint,
            retry_after: answer.retry_after.map(Duration::from_secs),
        };
    }
    let document = serde_json::from_slice::<Value>(&answer.body).ok();
    let member = |name: &str| {
        document
            .as_ref()
            .and_then(|document| document.get(name))
            .and_then(Value::as_str)
    };
    let (error, description) =
        if let Some(code) = member("error").filter(|code| is_error_code(code)) {
            (code, member("error_description"))
        } else if let Some(slug) = member("type")
            .and_then(|kind| kind.strip_prefix(PROBLEM_TYPE))
            .filter(|slug| is_error_code(slug))
        {
            (slug, member("title"))
        } else {
            return Error::Status {
                endpoint,
                status: answer.status,
            };
        };
    Error::OAuth(Box::new(OAuthError {
        error: error.to_string(),
        description: description.map(printable),
        refusal: member("refusal")
            .filter(|refusal| is_error_code(refusal))
            .map(str::to_string),
        reason: member("reason").map(printable),
        organization: member("organization")
            .filter(|organization| is_uuid(organization))
            .map(str::to_string),
        status: Some(answer.status),
    }))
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
async fn send(request: reqwest::RequestBuilder, endpoint: &'static str) -> Result<Answer, Error> {
    let unreachable = |error: reqwest::Error| Error::Unreachable {
        endpoint,
        detail: error.without_url().to_string(),
    };
    let mut response = request.send().await.map_err(unreachable)?;
    let status = response.status().as_u16();
    let retry_after = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(retry_after);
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
    Ok(Answer {
        status,
        retry_after,
        body,
    })
}

/// `Retry-After` as whole seconds: 1 to 10 digits and nothing else, no sign and no date.
pub(crate) fn retry_after(value: &str) -> Option<u64> {
    let value = value.trim();
    if (1..=10).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_digit()) {
        value.parse().ok()
    } else {
        None
    }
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

/// A server's text, cut short and without control characters, before it enters an error.
pub(crate) fn printable(text: &str) -> String {
    text.chars()
        .filter(|character| !character.is_control())
        .take(300)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The answers every package of the SDK turns into the same error.
    const REFUSALS: &str = include_str!("../../../testdata/refusals.json");

    fn answer_of(case: &Value) -> Answer {
        let body = match (case.get("body"), case.get("raw_body")) {
            (Some(body), _) => body.to_string().into_bytes(),
            (None, Some(raw)) => raw.as_str().unwrap().as_bytes().to_vec(),
            (None, None) => Vec::new(),
        };
        let retry_after = case
            .pointer("/headers/retry-after")
            .and_then(Value::as_str)
            .and_then(retry_after);
        Answer {
            status: case["status"].as_u64().unwrap() as u16,
            retry_after,
            body,
        }
    }

    #[test]
    fn every_shared_refusal_is_read_as_the_other_packages_read_it() {
        let fixture: Value = serde_json::from_str(REFUSALS).unwrap();
        for case in fixture["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let expect = &case["expect"];
            let text = |name: &str| expect.get(name).and_then(Value::as_str);
            let status = expect["status"].as_u64().unwrap() as u16;
            match (text("kind").unwrap(), error_of("token", &answer_of(case))) {
                ("oauth", Error::OAuth(error)) => {
                    assert_eq!(Some(error.error()), text("error"), "{name}");
                    assert_eq!(Some(error.kind().as_str()), text("error_kind"), "{name}");
                    assert_eq!(error.description(), text("description"), "{name}");
                    assert_eq!(error.refusal(), text("refusal"), "{name}");
                    assert_eq!(error.reason(), text("reason"), "{name}");
                    assert_eq!(error.organization(), text("organization"), "{name}");
                    assert_eq!(error.status(), Some(status), "{name}");
                }
                ("too_many_requests", Error::TooManyRequests { retry_after, .. }) => {
                    let expected = expect.get("retry_after").and_then(Value::as_u64);
                    assert_eq!(retry_after.map(|wait| wait.as_secs()), expected, "{name}");
                }
                ("status", Error::Status { status: got, .. }) => assert_eq!(got, status, "{name}"),
                (kind, other) => panic!("{name}: expected {kind}, got {other:?}"),
            }
        }
    }
}
