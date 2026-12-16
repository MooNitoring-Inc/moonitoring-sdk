//! What can go wrong. No error ever carries a token, a code, a verifier or a secret.

use std::time::Duration;

/// An error of the client.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The application's configuration cannot work, such as a missing redirect URI.
    #[error("invalid configuration: {0}")]
    Configuration(String),
    /// The issuer's discovery document is missing, malformed or names another issuer.
    #[error("the issuer's metadata cannot be used: {0}")]
    Discovery(String),
    /// An endpoint could not be reached.
    #[error("the {endpoint} endpoint could not be reached: {detail}")]
    Unreachable {
        /// Which endpoint.
        endpoint: &'static str,
        /// What failed.
        detail: String,
    },
    /// The issuer's keys could not be fetched, or do not hold the key of a grant's answer, whatever the reason:
    /// unreachable, a timeout, a status (a `429`, a `503`, a proxy's `401`) or an answer that is not a key set. When it
    /// happens after a grant was answered, **`refresh_token` carries the rotated refresh token, the only thing to
    /// keep**: the one sent is spent. After a renewal keep it in the session
    /// (`WebSession::keep_rotated_refresh_token`) and renew again later; after a sign-in revoke it and start again.
    /// Before a grant it carries none, and nothing was sent.
    #[error("the issuer's keys could not be fetched: {detail}")]
    KeysUnavailable {
        /// What failed.
        detail: String,
        /// The refresh token of the grant whose answer could not be verified, already rotated, when there was one.
        refresh_token: Option<RotatedRefreshToken>,
    },
    /// An endpoint answered with an unexpected status and no error code of the issuer.
    #[error("the {endpoint} endpoint answered with status {status}")]
    Status {
        /// Which endpoint.
        endpoint: &'static str,
        /// The HTTP status.
        status: u16,
    },
    /// The issuer is receiving too many requests (429): try again after `retry_after`, when it said.
    #[error("the {endpoint} endpoint is receiving too many requests")]
    TooManyRequests {
        /// Which endpoint.
        endpoint: &'static str,
        /// The wait the issuer asked for in `Retry-After`, when it gave a number of seconds.
        retry_after: Option<Duration>,
    },
    /// The authorization server refused the request with its own error code, such as `invalid_grant` when a refresh
    /// token was revoked or `organization_not_admitted` when the app may not work in that Organization.
    #[error("{0}")]
    OAuth(Box<OAuthError>),
    /// An endpoint answered something this client cannot use.
    #[error("the {endpoint} endpoint answered something unusable: {detail}")]
    InvalidResponse {
        /// Which endpoint.
        endpoint: &'static str,
        /// What was wrong.
        detail: String,
    },
    /// The browser came back with an answer that is refused.
    #[error("the sign-in's answer was refused: {0}")]
    Callback(#[from] CallbackError),
    /// The person declined the sign-in (`error=access_denied`).
    #[error("the person declined the sign-in")]
    AccessDenied,
    /// The ID token was refused.
    #[error("the ID token was refused: {0}")]
    IdToken(#[from] IdTokenError),
    /// A sign-in without an ID token got an access token that is not one the issuer signed for this app: another
    /// issuer, audience, app or Organization than the answer's, expired, or signed with an unknown key.
    #[error("the access token is not one the issuer signed for this app")]
    InvalidAccessToken,
    /// A Log in as sign-in, or its session, was refused.
    #[error("the Log in as session was refused: {0}")]
    ActAs(#[from] ActAsError),
    /// The application's [`HeaderSource`](crate::HeaderSource) could not give the headers of a call. Return it from
    /// your own source, with a message that carries no secret.
    #[error("the headers of a call could not be made: {0}")]
    HeaderSource(String),
    /// The person did not come back from the browser in time.
    #[error("the sign-in did not complete within {0:?}")]
    TimedOut(Duration),
    /// The loopback listener of a native sign-in failed.
    #[error("the sign-in listener failed: {0}")]
    Listener(String),
    /// The browser could not be opened.
    #[error("the browser could not be opened: {0}")]
    Browser(String),
    /// The operating system gave no random bytes.
    #[error("the operating system gave no random bytes")]
    Random,
}

impl Error {
    /// The issuer's refusal, when this is one.
    pub fn oauth(&self) -> Option<&OAuthError> {
        match self {
            Self::OAuth(error) => Some(error),
            _ => None,
        }
    }
}

/// What the issuer refused, as it said it: an error of RFC 6749 (`error`, `error_description`) with the members
/// MooNitoring adds (`refusal`, `reason`), or a MooNitoring Problem Details (`urn:moonitoring:problem:<slug>`).
/// Every text is the issuer's, cut short and without control characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthError {
    pub(crate) error: String,
    pub(crate) description: Option<String>,
    pub(crate) refusal: Option<String>,
    pub(crate) reason: Option<String>,
    pub(crate) organization: Option<String>,
    pub(crate) status: Option<u16>,
}

impl OAuthError {
    /// The error code as received, such as `invalid_grant`, or the slug of a Problem Details type, such as
    /// `refused-while-acting-as`.
    pub fn error(&self) -> &str {
        &self.error
    }

    /// The code, normalized: the same for the RFC 6749 spelling and the Problem Details one.
    pub fn kind(&self) -> OAuthErrorKind {
        OAuthErrorKind::of(&self.error)
    }

    /// `error_description`, or the `title` of a Problem Details.
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// With `organization_not_admitted`, why: `blocked`, `not_listed`, `not_installed`, `inactive` or
    /// `not_a_member`.
    pub fn refusal(&self) -> Option<&str> {
        self.refusal.as_deref()
    }

    /// With the refusal `blocked`, the reason of the rule, written by whoever set it.
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    /// The Organization refused, when a Problem Details names it.
    pub fn organization(&self) -> Option<&str> {
        self.organization.as_deref()
    }

    /// The HTTP status of the answer; none for an error the browser brought back to the callback.
    pub fn status(&self) -> Option<u16> {
        self.status
    }
}

impl std::fmt::Display for OAuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the authorization server refused the request: {}",
            self.error
        )?;
        if let Some(refusal) = &self.refusal {
            write!(f, " ({refusal})")?;
        }
        Ok(())
    }
}

impl std::error::Error for OAuthError {}

/// The error codes an application acts on, whichever spelling the issuer used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OAuthErrorKind {
    /// `invalid_request`.
    InvalidRequest,
    /// `invalid_client`: the app's credentials, or the app itself (disabled, suspended), are refused. Never the
    /// person's doing.
    InvalidClient,
    /// `invalid_grant`: the code or the refresh token is no longer accepted; the person signs in again.
    InvalidGrant,
    /// `unauthorized_client`.
    UnauthorizedClient,
    /// `unsupported_grant_type`.
    UnsupportedGrantType,
    /// `invalid_scope`.
    InvalidScope,
    /// `invalid_target` (RFC 8707).
    InvalidTarget,
    /// `access_denied`.
    AccessDenied,
    /// `server_error`.
    ServerError,
    /// `temporarily_unavailable`.
    TemporarilyUnavailable,
    /// `organization_not_admitted`: the app may not work in that Organization; see
    /// [`OAuthError::refusal`].
    OrganizationNotAdmitted,
    /// `reauthentication-required`: the action needs a sign-in at most five minutes old.
    ReauthenticationRequired,
    /// `refused-while-acting-as`: not allowed during a Log in as session.
    RefusedWhileActingAs,
    /// A code this client does not know; read [`OAuthError::error`].
    Other,
}

impl OAuthErrorKind {
    fn of(code: &str) -> Self {
        match code.replace('-', "_").as_str() {
            "invalid_request" => Self::InvalidRequest,
            "invalid_client" => Self::InvalidClient,
            "invalid_grant" => Self::InvalidGrant,
            "unauthorized_client" => Self::UnauthorizedClient,
            "unsupported_grant_type" => Self::UnsupportedGrantType,
            "invalid_scope" => Self::InvalidScope,
            "invalid_target" => Self::InvalidTarget,
            "access_denied" => Self::AccessDenied,
            "server_error" => Self::ServerError,
            "temporarily_unavailable" => Self::TemporarilyUnavailable,
            "organization_not_admitted" => Self::OrganizationNotAdmitted,
            "reauthentication_required" => Self::ReauthenticationRequired,
            "refused_while_acting_as" => Self::RefusedWhileActingAs,
            _ => Self::Other,
        }
    }

    /// The normalized code, in snake case, as every package of the SDK names it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidClient => "invalid_client",
            Self::InvalidGrant => "invalid_grant",
            Self::UnauthorizedClient => "unauthorized_client",
            Self::UnsupportedGrantType => "unsupported_grant_type",
            Self::InvalidScope => "invalid_scope",
            Self::InvalidTarget => "invalid_target",
            Self::AccessDenied => "access_denied",
            Self::ServerError => "server_error",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
            Self::OrganizationNotAdmitted => "organization_not_admitted",
            Self::ReauthenticationRequired => "reauthentication_required",
            Self::RefusedWhileActingAs => "refused_while_acting_as",
            Self::Other => "other",
        }
    }
}

/// Why the answer the browser brought back was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CallbackError {
    /// No `state`: the answer cannot be tied to a request of this browser.
    #[error("the answer carries no state")]
    MissingState,
    /// Another `state`: the answer belongs to another request, or was forged.
    #[error("the answer's state is not the one sent")]
    StateMismatch,
    /// The issuer announces `iss` in its answers (RFC 9207) and this one has none.
    #[error("the answer carries no issuer")]
    MissingIssuer,
    /// The answer names another issuer (RFC 9207): a mix-up attack, or a misconfiguration.
    #[error("the answer names another issuer")]
    IssuerMismatch,
    /// Neither a `code` nor an `error`.
    #[error("the answer carries no code")]
    MissingCode,
    /// A parameter appears more than once.
    #[error("the answer repeats the parameter {0}")]
    DuplicateParameter(String),
}

/// Why an ID token was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IdTokenError {
    /// The scope asked for `openid` and the token endpoint gave no ID token.
    #[error("no ID token was issued")]
    Missing,
    /// Not a JWT this client can read.
    #[error("the ID token is malformed")]
    Malformed,
    /// Signed with an algorithm this client does not accept (never `none`, never a shared secret).
    #[error("the ID token is signed with {0}, which is not accepted")]
    UnsupportedAlgorithm(String),
    /// Signed with a key the issuer does not publish.
    #[error("the ID token is signed with an unknown key")]
    UnknownKey,
    /// The signature does not match.
    #[error("the ID token's signature is invalid")]
    BadSignature,
    /// Issued by another issuer.
    #[error("the ID token was issued by another issuer")]
    IssuerMismatch,
    /// Issued for another client.
    #[error("the ID token was issued for another client")]
    AudienceMismatch,
    /// Several audiences, and `azp` is not this client.
    #[error("the ID token's authorized party is another client")]
    AuthorizedPartyMismatch,
    /// Expired.
    #[error("the ID token has expired")]
    Expired,
    /// Not valid yet.
    #[error("the ID token is not valid yet")]
    NotYetValid,
    /// A sign-in expects a `nonce` and the token carries none.
    #[error("the ID token carries no nonce")]
    MissingNonce,
    /// Another `nonce`: the token was issued for another sign-in, or replayed.
    #[error("the ID token's nonce is not the one sent")]
    NonceMismatch,
    /// A claim OpenID Connect requires is missing.
    #[error("the ID token has no {0} claim")]
    MissingClaim(String),
    /// The `userinfo` answer names another person than the ID token.
    #[error("the userinfo answer is about another subject")]
    SubjectMismatch,
}

/// Why a Log in as sign-in, or its session, was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ActAsError {
    /// The launch named no session id `access` could have given (a UUID).
    #[error("the launch names no Log in as session")]
    InvalidSession,
    /// A Log in as sign-in got a person's own token instead of the session's.
    #[error("the answer is not the token of a Log in as session")]
    Missing,
    /// A person's sign-in got the token of a Log in as session.
    #[error("a person's sign-in got the token of a Log in as session")]
    Unexpected,
    /// The token belongs to another session than the one launched.
    #[error("the token belongs to another Log in as session")]
    SessionMismatch,
    /// The session's access token is not one the issuer signed for this app and this session.
    #[error("the token of the Log in as session is not valid")]
    InvalidToken,
    /// The session has ended: it is never renewed.
    #[error("the Log in as session has ended")]
    Ended,
}

/// The refresh token a grant rotated before its answer could be verified ([`Error::KeysUnavailable`]). It is not a
/// set of tokens: nothing in it is verified, and only the refresh token may be kept. Never shown by `Debug`.
#[derive(Clone)]
pub struct RotatedRefreshToken(crate::Secret);

impl RotatedRefreshToken {
    pub(crate) fn new(secret: crate::Secret) -> Self {
        Self(secret)
    }

    /// The refresh token, to keep where the spent one was, or to revoke.
    pub fn secret(&self) -> &crate::Secret {
        &self.0
    }
}

impl std::fmt::Debug for RotatedRefreshToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RotatedRefreshToken(redacted)")
    }
}
