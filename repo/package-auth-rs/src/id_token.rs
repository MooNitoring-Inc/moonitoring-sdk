//! Verifying an ID token (OpenID Connect Core, section 3.1.3.7).

use std::str::FromStr;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::{Algorithm, Validation};
use serde::Deserialize;

use crate::http::Http;
use crate::jwks::JwksCache;
use crate::{Error, IdTokenClaims, IdTokenError, Secret};

/// The algorithms accepted when the issuer names none: never `none`, and never a shared secret, which would make
/// the client secret a signing key.
const DEFAULT_ALGORITHMS: [Algorithm; 3] = [Algorithm::ES256, Algorithm::RS256, Algorithm::EdDSA];

/// What a token is checked against.
pub(crate) struct Expected<'a> {
    pub(crate) issuer: &'a str,
    pub(crate) client_id: &'a str,
    /// The `nonce` of the sign-in; `None` for a token from a refresh, which carries the first one or none.
    pub(crate) nonce: Option<&'a Secret>,
    /// The algorithms the issuer announces.
    pub(crate) algorithms: &'a [String],
    pub(crate) clock_skew: Duration,
    /// Whether the token is the answer of a grant or one the application holds.
    pub(crate) lookup: crate::jwks::Lookup,
}

/// The header's `alg`, read before anything else, so that an algorithm this client refuses is named in the error.
#[derive(Deserialize)]
pub(crate) struct RawHeader {
    pub(crate) alg: String,
    #[serde(default)]
    pub(crate) kid: Option<String>,
}

/// Verifies the signature with the issuer's key, then `iss`, `aud`, `azp`, `exp`, `nbf`, `iat` and `nonce`.
pub(crate) async fn verify(
    token: &Secret,
    expected: &Expected<'_>,
    keys: &JwksCache,
    http: &Http,
) -> Result<IdTokenClaims, Error> {
    let header = read_header(token.expose())?;
    let alg = accepted_algorithm(&header.alg, expected.algorithms)?;
    let key = keys
        .key_for(http, header.kid.as_deref(), alg, expected.lookup)
        .await?;

    let mut validation = Validation::new(alg);
    validation.set_issuer(&[expected.issuer]);
    validation.set_audience(&[expected.client_id]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    validation.validate_nbf = true;
    validation.leeway = expected.clock_skew.as_secs();

    let claims = jsonwebtoken::decode::<IdTokenClaims>(token.expose(), &key, &validation)
        .map_err(|error| refusal(error.kind()))?
        .claims;

    if !claims.has_issued_at() {
        return Err(IdTokenError::MissingClaim("iat".into()).into());
    }
    if (claims.audience().is_many() || claims.authorized_party().is_some())
        && claims.authorized_party() != Some(expected.client_id)
    {
        return Err(IdTokenError::AuthorizedPartyMismatch.into());
    }
    if let Some(nonce) = expected.nonce {
        match claims.nonce() {
            None => return Err(IdTokenError::MissingNonce.into()),
            Some(sent) if !nonce.matches(sent) => return Err(IdTokenError::NonceMismatch.into()),
            Some(_) => {}
        }
    }
    Ok(claims)
}

pub(crate) fn read_header(token: &str) -> Result<RawHeader, Error> {
    let encoded = token.split('.').next().ok_or(IdTokenError::Malformed)?;
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| IdTokenError::Malformed)?;
    serde_json::from_slice(&bytes).map_err(|_| IdTokenError::Malformed.into())
}

/// `alg`, when it is an asymmetric algorithm the issuer announces (or one of [`DEFAULT_ALGORITHMS`] when it
/// announces none).
pub(crate) fn accepted_algorithm(alg: &str, announced: &[String]) -> Result<Algorithm, Error> {
    let refused = || IdTokenError::UnsupportedAlgorithm(printable_alg(alg));
    let parsed = Algorithm::from_str(alg).map_err(|_| refused())?;
    let asymmetric = !matches!(
        parsed,
        Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512
    );
    let allowed = if announced.is_empty() {
        DEFAULT_ALGORITHMS.contains(&parsed)
    } else {
        announced.iter().any(|name| name == alg)
    };
    if asymmetric && allowed {
        Ok(parsed)
    } else {
        Err(refused().into())
    }
}

fn printable_alg(alg: &str) -> String {
    alg.chars()
        .filter(char::is_ascii_alphanumeric)
        .take(16)
        .collect()
}

fn refusal(kind: &ErrorKind) -> Error {
    match kind {
        ErrorKind::InvalidSignature => IdTokenError::BadSignature,
        ErrorKind::ExpiredSignature => IdTokenError::Expired,
        ErrorKind::ImmatureSignature => IdTokenError::NotYetValid,
        ErrorKind::InvalidIssuer => IdTokenError::IssuerMismatch,
        ErrorKind::InvalidAudience => IdTokenError::AudienceMismatch,
        ErrorKind::MissingRequiredClaim(claim) => IdTokenError::MissingClaim(claim.clone()),
        ErrorKind::InvalidAlgorithm | ErrorKind::MissingAlgorithm => {
            IdTokenError::UnsupportedAlgorithm(String::new())
        }
        _ => IdTokenError::Malformed,
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn none_and_shared_secrets_are_never_accepted() {
        assert!(accepted_algorithm("ES256", &[]).is_ok());
        assert!(accepted_algorithm("none", &[]).is_err());
        assert!(accepted_algorithm("HS256", &[]).is_err());
        assert!(accepted_algorithm("HS256", &["HS256".into()]).is_err());
        assert!(accepted_algorithm("RS256", &["ES256".into()]).is_err());
        assert!(accepted_algorithm("ES256", &["ES256".into()]).is_ok());
    }
}
