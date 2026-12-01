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
    /// An endpoint answered with an unexpected status and no OAuth error.
    #[error("the {endpoint} endpoint answered with status {status}")]
    Status {
        /// Which endpoint.
        endpoint: &'static str,
        /// The HTTP status.
        status: u16,
    },
    /// The authorization server refused the request with an OAuth error, such as `invalid_grant` when a refresh
    /// token was revoked or has expired.
    #[error("the authorization server refused the request: {error}")]
    OAuth {
        /// The OAuth error code.
        error: String,
        /// The server's description, when it gave one.
        description: Option<String>,
    },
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
