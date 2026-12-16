//! The access token of a person, read when the sign-in has no ID token: an app that asks for Organization access
//! only, or a Log in as session. The token is verified before anything in it is believed.

use serde::Deserialize;

use crate::http::Http;
use crate::id_token::{Expected, accepted_algorithm, read_header};
use crate::jwks::JwksCache;
use crate::{Audience, Error, IdTokenError, Secret};

/// The audience of a person's Organization token.
const ORGANIZATION_AUDIENCE: &str = "organization";

/// `act` of the token: who acts.
#[derive(Deserialize)]
struct Actor {
    sub: String,
}

/// What a person's Organization token says.
#[derive(Deserialize)]
struct Claims {
    sub: String,
    exp: u64,
    #[serde(default)]
    aud: Option<Audience>,
    #[serde(default)]
    org: Option<String>,
    #[serde(default)]
    sid: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    act: Option<Actor>,
}

/// A verified Organization token.
pub(crate) struct Verified {
    pub(crate) subject: String,
    pub(crate) expires_at: u64,
    pub(crate) session: Option<String>,
    pub(crate) actor: Option<String>,
}

/// Why a token was not believed.
pub(crate) enum Refused {
    /// The token is not one the issuer signed for this app, as an Organization token of the answer's Organization.
    Invalid,
    /// The keys could not be read: the error as it came.
    Unavailable(Error),
}

/// Whether `token` has the shape of a JWT: three parts, so that it is this issuer's to read. An opaque token of
/// another issuer is left alone.
pub(crate) fn is_jwt(token: &str) -> bool {
    let mut parts = token.split('.');
    let shaped = parts.by_ref().take(3).all(|part| !part.is_empty());
    shaped && parts.next().is_none() && token.matches('.').count() == 2
}

/// Verifies a person's Organization token: the issuer's signature (with the algorithms of ID tokens), `iss`, `exp`
/// and `nbf`, `aud` exactly `organization`, `client_id` this app, a person in `sub`, and `org` equal to the answer's
/// `active_organization`, both absent for a person who has none.
pub(crate) async fn verify(
    token: &Secret,
    active_organization: Option<&str>,
    expected: &Expected<'_>,
    keys: &JwksCache,
    http: &Http,
) -> Result<Verified, Refused> {
    let header = read_header(token.expose()).map_err(|_| Refused::Invalid)?;
    let alg = accepted_algorithm(&header.alg, expected.algorithms).map_err(|_| Refused::Invalid)?;
    let key = match keys.key_for(http, header.kid.as_deref(), alg).await {
        Ok(key) => key,
        Err(Error::IdToken(IdTokenError::UnknownKey)) => return Err(Refused::Invalid),
        Err(other) => return Err(Refused::Unavailable(other)),
    };
    let mut validation = jsonwebtoken::Validation::new(alg);
    validation.set_issuer(&[expected.issuer]);
    validation.validate_aud = false;
    validation.set_required_spec_claims(&["exp", "iss", "sub"]);
    validation.validate_nbf = true;
    validation.leeway = expected.clock_skew.as_secs();
    let claims = jsonwebtoken::decode::<Claims>(token.expose(), &key, &validation)
        .map_err(|_| Refused::Invalid)?
        .claims;
    let organization_token = match &claims.aud {
        Some(Audience::One(audience)) => audience == ORGANIZATION_AUDIENCE,
        Some(Audience::Many(audiences)) => audiences == &[ORGANIZATION_AUDIENCE],
        None => false,
    };
    if !organization_token
        || claims.org.as_deref() != active_organization
        || claims.client_id.as_deref() != Some(expected.client_id)
        || claims.sub.is_empty()
    {
        return Err(Refused::Invalid);
    }
    Ok(Verified {
        subject: claims.sub,
        expires_at: claims.exp,
        session: claims.sid,
        actor: claims
            .act
            .map(|act| act.sub)
            .filter(|actor| !actor.is_empty()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_three_parts_make_a_jwt() {
        assert!(is_jwt("a.b.c"));
        for opaque in [
            "",
            "an-opaque-token",
            "a.b",
            "a.b.c.d",
            "a..c",
            ".b.c",
            "a.b.",
        ] {
            assert!(!is_jwt(opaque), "{opaque}");
        }
    }
}
