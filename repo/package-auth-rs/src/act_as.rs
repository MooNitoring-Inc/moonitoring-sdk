//! Log in as: a member of MooNitoring's staff signed in to the app as a person, for a session of at most 30
//! minutes that is never renewed. Only first-party web apps that MooNitoring launches for it meet one.

use serde::Deserialize;

use crate::access_token::{self, Refused};
use crate::http::Http;
use crate::id_token::Expected;
use crate::jwks::JwksCache;
use crate::{ActAsError, Error, Secret};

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

/// Whether `value` is a UUID in its usual form, as `access` gives a session or an Organization id: nothing else
/// reaches the Console or the token endpoint.
pub(crate) fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.char_indices().all(|(index, character)| match index {
            8 | 13 | 18 | 23 => character == '-',
            _ => character.is_ascii_hexdigit(),
        })
}

/// Verifies the access token of the Log in as session `session`: a person's Organization token
/// ([`access_token::verify`]) whose `sid` is the session and whose `act` names a member of staff.
pub(crate) async fn verify(
    token: &Secret,
    session: &str,
    active_organization: Option<&str>,
    expected: &Expected<'_>,
    keys: &JwksCache,
    http: &Http,
) -> Result<ActAs, Error> {
    let verified =
        match access_token::verify(token, active_organization, expected, keys, http).await {
            Ok(verified) => verified,
            Err(Refused::Invalid) => return Err(ActAsError::InvalidToken.into()),
            Err(Refused::Unavailable(error)) => return Err(error),
        };
    match (verified.session.as_deref(), verified.actor) {
        (Some(sid), Some(actor)) if sid == session => Ok(ActAs {
            session: session.to_string(),
            subject: verified.subject,
            actor,
            ends_at: verified.expires_at,
        }),
        _ => Err(ActAsError::InvalidToken.into()),
    }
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
