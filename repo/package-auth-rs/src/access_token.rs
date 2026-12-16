//! The access token of a person, read when the sign-in has no ID token: an app that asks for Organization access
//! only, or a Log in as session. The token is verified before anything in it is believed.

use serde_json::{Map, Value};

use crate::http::Http;
use crate::id_token::{Expected, accepted_algorithm, read_header};
use crate::jwks::JwksCache;
use crate::{Error, IdTokenError, Secret};

/// The audience of a person's Organization token.
const ORGANIZATION_AUDIENCE: &str = "organization";

/// A verified Organization token.
pub(crate) struct Verified {
    pub(crate) subject: String,
    pub(crate) expires_at: u64,
    /// The member of staff acting, on the Log in as path.
    pub(crate) actor: Option<String>,
}

/// Which token is read: a person's own, or the token of the Log in as session launched.
#[derive(Clone, Copy)]
pub(crate) enum Path<'a> {
    /// A person's sign-in, refresh or switch without an ID token: `act` and `sid` are refused, since `access` writes
    /// them only in the token of a Log in as session.
    Person,
    /// The Log in as session `session`: `sid` is it and `act` names a member of staff.
    ActAs(&'a str),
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
/// `active_organization`, both absent for a person who has none. A member is present when its name is in the token,
/// whatever its value: `"org": null` is not an absent `org`. Then the members of the `path`.
pub(crate) async fn verify(
    token: &Secret,
    active_organization: Option<&str>,
    path: Path<'_>,
    expected: &Expected<'_>,
    keys: &JwksCache,
    http: &Http,
) -> Result<Verified, Refused> {
    let header = read_header(token.expose()).map_err(|_| Refused::Invalid)?;
    let alg = accepted_algorithm(&header.alg, expected.algorithms).map_err(|_| Refused::Invalid)?;
    let key = match keys
        .key_for(http, header.kid.as_deref(), alg, expected.lookup)
        .await
    {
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
    let claims = jsonwebtoken::decode::<Map<String, Value>>(token.expose(), &key, &validation)
        .map_err(|_| Refused::Invalid)?
        .claims;
    read(&claims, active_organization, path, expected.client_id).ok_or(Refused::Invalid)
}

/// The members of verified claims, by the rules of [`verify`]; `None` when one breaks them.
fn read(
    claims: &Map<String, Value>,
    active_organization: Option<&str>,
    path: Path<'_>,
    client_id: &str,
) -> Option<Verified> {
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    let subject = text("sub").filter(|subject| !subject.is_empty())?;
    let expires_at = claims.get("exp").and_then(Value::as_u64)?;
    let organization_token = match claims.get("aud") {
        Some(Value::String(audience)) => audience == ORGANIZATION_AUDIENCE,
        Some(Value::Array(audiences)) => {
            audiences.len() == 1 && audiences[0].as_str() == Some(ORGANIZATION_AUDIENCE)
        }
        _ => false,
    };
    let organization_matches = match (claims.get("org"), active_organization) {
        (None, None) => true,
        (Some(Value::String(organization)), Some(active)) => organization == active,
        _ => false,
    };
    if !organization_token || !organization_matches || text("client_id") != Some(client_id) {
        return None;
    }
    let actor = match path {
        Path::Person if claims.contains_key("act") || claims.contains_key("sid") => return None,
        Path::Person => None,
        Path::ActAs(session) => {
            let actor = claims
                .get("act")
                .and_then(|act| act.get("sub"))
                .and_then(Value::as_str)
                .filter(|actor| !actor.is_empty())?;
            if text("sid") != Some(session) {
                return None;
            }
            Some(actor.to_string())
        }
    };
    Some(Verified {
        subject: subject.to_string(),
        expires_at,
        actor,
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
