//! Log in as: a member of MooNitoring's staff signed in to the app as a person, for a session of at most 30
//! minutes that is never renewed. Only first-party web apps that MooNitoring launches for it meet one.

use serde::Deserialize;

use crate::http::Http;
use crate::id_token::{Expected, accepted_algorithm, read_header};
use crate::jwks::JwksCache;
use crate::{ActAsError, Error, IdTokenError, Secret};

/// A Log in as session, from the token `access` issued for it. The access token is verified: signed by the
/// issuer for this app and this session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActAs {
    session: String,
    subject: String,
    actor: String,
    ends_at: u64,
}

impl ActAs {
    /// The session's id (`sid`), the one the launch named.
    pub fn session(&self) -> &str {
        &self.session
    }

    /// The person the staff member acts as (`sub`).
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// The member of staff acting (`act.sub`, RFC 8693): show who is acting, on every page.
    pub fn actor(&self) -> &str {
        &self.actor
    }

    /// When the session and its token end, in seconds since the epoch: the token's `exp`.
    pub fn ends_at(&self) -> u64 {
        self.ends_at
    }

    #[cfg(feature = "web")]
    pub(crate) fn restore(session: String, subject: String, actor: String, ends_at: u64) -> Self {
        Self {
            session,
            subject,
            actor,
            ends_at,
        }
    }
}

/// `act_as` of the token answer.
#[derive(Deserialize)]
pub(crate) struct ActAsAnswer {
    pub(crate) session: String,
}

/// `act` of the token: who acts.
#[derive(Deserialize)]
struct Actor {
    sub: String,
}

/// What the session's access token says.
#[derive(Deserialize)]
struct SessionClaims {
    sub: String,
    exp: u64,
    #[serde(default)]
    aud: Option<crate::Audience>,
    #[serde(default)]
    org: Option<String>,
    #[serde(default)]
    sid: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    act: Option<Actor>,
}

/// Whether `value` is a UUID in its usual form, as `access` gives a session or an Organization id: nothing else
/// reaches the Console or the token endpoint.
pub(crate) fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.char_indices().all(|(index, character)| match index {
            8 | 13 | 18 | 23 => character == '-',
            _ => character.is_ascii_hexdigit(),
        })
}

/// The audience of a person's Organization token.
const ORGANIZATION_AUDIENCE: &str = "organization";

/// Verifies the access token of the Log in as session `session`: the issuer's signature (with the algorithms of
/// ID tokens), `iss`, `exp` and `nbf`, `sid` the session, `client_id` this app, a person in `sub`, a member of
/// staff in `act`, `aud` an Organization token's and `org` the answer's `active_organization`.
pub(crate) async fn verify(
    token: &Secret,
    session: &str,
    active_organization: Option<&str>,
    expected: &Expected<'_>,
    keys: &JwksCache,
    http: &Http,
) -> Result<ActAs, Error> {
    let invalid = || Error::ActAs(ActAsError::InvalidToken);
    let header = read_header(token.expose()).map_err(|_| invalid())?;
    let alg = accepted_algorithm(&header.alg, expected.algorithms).map_err(|_| invalid())?;
    let key = match keys.key_for(http, header.kid.as_deref(), alg).await {
        Ok(key) => key,
        Err(Error::IdToken(IdTokenError::UnknownKey)) => return Err(invalid()),
        Err(other) => return Err(other),
    };
    let mut validation = jsonwebtoken::Validation::new(alg);
    validation.set_issuer(&[expected.issuer]);
    validation.validate_aud = false;
    validation.set_required_spec_claims(&["exp", "iss", "sub"]);
    validation.validate_nbf = true;
    validation.leeway = expected.clock_skew.as_secs();
    let claims = jsonwebtoken::decode::<SessionClaims>(token.expose(), &key, &validation)
        .map_err(|_| invalid())?
        .claims;
    let actor = claims.act.map(|act| act.sub).unwrap_or_default();
    let organization_token = match &claims.aud {
        Some(crate::Audience::One(audience)) => audience == ORGANIZATION_AUDIENCE,
        Some(crate::Audience::Many(audiences)) => audiences == &[ORGANIZATION_AUDIENCE],
        None => false,
    };
    if !organization_token
        || claims.org.is_none()
        || claims.org.as_deref() != active_organization
        || claims.sid.as_deref() != Some(session)
        || claims.client_id.as_deref() != Some(expected.client_id)
        || claims.sub.is_empty()
        || actor.is_empty()
    {
        return Err(invalid());
    }
    Ok(ActAs {
        session: session.to_string(),
        subject: claims.sub,
        actor,
        ends_at: claims.exp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_uuid_names_a_session() {
        assert!(is_uuid("1b4e28ba-2fa1-41d2-883f-0016d3cca427"));
        for bad in [
            "",
            "1b4e28ba2fa141d2883f0016d3cca427",
            "1b4e28ba-2fa1-41d2-883f-0016d3cca42",
            "1b4e28ba-2fa1-41d2-883f-0016d3cca42g",
            "../../evil-2fa1-41d2-883f-0016d3cca427",
        ] {
            assert!(!is_uuid(bad), "{bad}");
        }
    }
}
