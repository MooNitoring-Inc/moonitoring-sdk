//! Discovery: the issuer's metadata (OpenID Connect Discovery 1.0, RFC 8414).

use serde::Deserialize;
use url::Url;

use crate::environment::is_loopback;
use crate::http::{Auth, Http};
use crate::{Error, Issuer};

/// The OpenID Connect discovery document, read first.
const OPENID_CONFIGURATION: &str = "/.well-known/openid-configuration";

/// The OAuth 2.0 metadata (RFC 8414), read when the issuer has no OpenID Connect document.
const OAUTH_AUTHORIZATION_SERVER: &str = "/.well-known/oauth-authorization-server";

/// The issuer's metadata, with what this client uses.
#[derive(Debug, Clone, Deserialize)]
pub struct ProviderMetadata {
    issuer: String,
    authorization_endpoint: Url,
    token_endpoint: Url,
    #[serde(default)]
    revocation_endpoint: Option<Url>,
    #[serde(default)]
    userinfo_endpoint: Option<Url>,
    #[serde(default)]
    jwks_uri: Option<Url>,
    #[serde(default)]
    end_session_endpoint: Option<Url>,
    #[serde(default)]
    code_challenge_methods_supported: Vec<String>,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Vec<String>,
    #[serde(default)]
    id_token_signing_alg_values_supported: Vec<String>,
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
}

impl ProviderMetadata {
    /// The metadata of a JSON document the application keeps itself, for
    /// [`Client::with_metadata`](crate::Client::with_metadata): an issuer whose endpoints this server reaches at an
    /// address of its own. It is checked like a discovered document when the client is built.
    pub fn from_json(document: &str) -> Result<Self, Error> {
        serde_json::from_str(document)
            .map_err(|error| Error::Discovery(format!("the document cannot be read: {error}")))
    }

    /// The issuer identifier, equal to the one configured.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Where the browser is sent to sign in.
    pub fn authorization_endpoint(&self) -> &Url {
        &self.authorization_endpoint
    }

    /// Where codes and refresh tokens are exchanged.
    pub fn token_endpoint(&self) -> &Url {
        &self.token_endpoint
    }

    /// Where tokens are revoked (RFC 7009), when the issuer has one.
    pub fn revocation_endpoint(&self) -> Option<&Url> {
        self.revocation_endpoint.as_ref()
    }

    /// Where the person's claims are read with an access token, when the issuer has one.
    pub fn userinfo_endpoint(&self) -> Option<&Url> {
        self.userinfo_endpoint.as_ref()
    }

    /// The issuer's public keys.
    pub fn jwks_uri(&self) -> Option<&Url> {
        self.jwks_uri.as_ref()
    }

    /// Where the browser is sent to end the session at the issuer (RP-initiated logout), when it has one.
    pub fn end_session_endpoint(&self) -> Option<&Url> {
        self.end_session_endpoint.as_ref()
    }

    /// Whether the issuer puts `iss` in its authorization answers (RFC 9207); then an answer without it is refused.
    pub fn authorization_response_iss_parameter_supported(&self) -> bool {
        self.authorization_response_iss_parameter_supported
    }

    /// The signing algorithms of its ID tokens.
    pub fn id_token_signing_alg_values_supported(&self) -> &[String] {
        &self.id_token_signing_alg_values_supported
    }

    /// Whether a confidential client sends its secret with HTTP Basic (the default of RFC 8414) rather than in the
    /// form.
    pub(crate) fn prefers_basic_auth(&self) -> bool {
        let methods = &self.token_endpoint_auth_methods_supported;
        methods.is_empty()
            || methods.iter().any(|method| method == "client_secret_basic")
            || !methods.iter().any(|method| method == "client_secret_post")
    }

    /// Checks that the document belongs to `issuer`, supports PKCE `S256` and names only endpoints that are safe
    /// to send a code or a token to.
    pub(crate) fn check(self, issuer: &Issuer) -> Result<Self, Error> {
        if self.issuer != issuer.as_str() {
            return Err(Error::Discovery("the document names another issuer".into()));
        }
        if !self.code_challenge_methods_supported.is_empty()
            && !self
                .code_challenge_methods_supported
                .iter()
                .any(|method| method == "S256")
        {
            return Err(Error::Discovery(
                "the issuer does not support PKCE S256".into(),
            ));
        }
        let endpoints = [
            Some(&self.authorization_endpoint),
            Some(&self.token_endpoint),
            self.revocation_endpoint.as_ref(),
            self.userinfo_endpoint.as_ref(),
            self.jwks_uri.as_ref(),
            self.end_session_endpoint.as_ref(),
        ];
        for endpoint in endpoints.into_iter().flatten() {
            if !safe_endpoint(issuer, endpoint) {
                return Err(Error::Discovery(
                    "the document names an endpoint that is not https".into(),
                ));
            }
        }
        Ok(self)
    }
}

/// Whether a code or a token may be sent to `endpoint`: `https`, or `http` on this computer for an issuer on this
/// computer.
pub(crate) fn safe_endpoint(issuer: &Issuer, endpoint: &Url) -> bool {
    match endpoint.scheme() {
        "https" => true,
        "http" => issuer.is_loopback() && is_loopback(endpoint),
        _ => false,
    }
}

/// Reads and checks the metadata of `issuer`: the OpenID Connect document, or the OAuth 2.0 one when the issuer
/// has no OpenID Connect document (404).
pub(crate) async fn discover(http: &Http, issuer: &Issuer) -> Result<ProviderMetadata, Error> {
    let openid = well_known(issuer, OPENID_CONFIGURATION, false)?;
    let metadata = match http
        .get_json::<ProviderMetadata>("discovery", &openid, Auth::None)
        .await
    {
        Err(Error::Status { status: 404, .. }) => {
            let oauth = well_known(issuer, OAUTH_AUTHORIZATION_SERVER, true)?;
            http.get_json::<ProviderMetadata>("discovery", &oauth, Auth::None)
                .await?
        }
        other => other?,
    };
    metadata.check(issuer)
}

/// The address of a well-known document. OpenID Connect appends it to the issuer's path; RFC 8414 inserts it
/// before the path.
fn well_known(issuer: &Issuer, suffix: &str, insert: bool) -> Result<Url, Error> {
    let mut url = issuer.url().clone();
    let path = url.path().trim_end_matches('/').to_string();
    let joined = if insert {
        format!("{suffix}{path}")
    } else {
        format!("{path}{suffix}")
    };
    url.set_path(&joined);
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn well_known_addresses_follow_each_specification() {
        let root = Issuer::custom("https://id.example").unwrap();
        assert_eq!(
            well_known(&root, OPENID_CONFIGURATION, false)
                .unwrap()
                .as_str(),
            "https://id.example/.well-known/openid-configuration"
        );
        let tenant = Issuer::custom("https://id.example/tenant").unwrap();
        assert_eq!(
            well_known(&tenant, OPENID_CONFIGURATION, false)
                .unwrap()
                .as_str(),
            "https://id.example/tenant/.well-known/openid-configuration"
        );
        assert_eq!(
            well_known(&tenant, OAUTH_AUTHORIZATION_SERVER, true)
                .unwrap()
                .as_str(),
            "https://id.example/.well-known/oauth-authorization-server/tenant"
        );
    }

    fn metadata(issuer: &str, endpoint: &str) -> ProviderMetadata {
        serde_json::from_value(serde_json::json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{endpoint}/authorize"),
            "token_endpoint": format!("{endpoint}/token"),
            "code_challenge_methods_supported": ["S256"],
        }))
        .unwrap()
    }

    #[test]
    fn a_document_of_another_issuer_or_with_plain_http_is_refused() {
        let issuer = Issuer::custom("https://id.example").unwrap();
        assert!(
            metadata("https://id.example", "https://id.example")
                .check(&issuer)
                .is_ok()
        );
        assert!(
            metadata("https://evil.example", "https://id.example")
                .check(&issuer)
                .is_err()
        );
        assert!(
            metadata("https://id.example", "http://id.example")
                .check(&issuer)
                .is_err()
        );
        let local = Issuer::custom("http://127.0.0.1:9").unwrap();
        assert!(
            metadata("http://127.0.0.1:9", "http://127.0.0.1:9")
                .check(&local)
                .is_ok()
        );
        assert!(
            metadata("http://127.0.0.1:9", "http://evil.example")
                .check(&local)
                .is_err()
        );
    }
}
