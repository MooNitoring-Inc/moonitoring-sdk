//! Headers the application adds to every call, made again before each one.

use std::future::Future;
use std::pin::Pin;

use crate::{Error, Secret};

/// What a [`HeaderSource`] gives: the headers of one call.
pub type HeaderFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<(String, Secret)>, Error>> + Send + 'a>>;

/// Headers made **before every call** to the issuer (discovery, keys, token, revocation, userinfo), for a gate in
/// front of it whose credential expires, such as the Identity-Aware Proxy in front of stage: a source returns
/// `Proxy-Authorization: Bearer <ID token>` and renews the token when it is about to expire. They are added after
/// the fixed headers of [`ClientConfig::header`](crate::ClientConfig::header), and win over one of the same name.
/// Their values are marked sensitive.
///
/// Any `Fn() -> impl Future<Output = Result<Vec<(String, Secret)>, Error>>` is a source:
///
/// ```
/// use moonitoring_auth::{ClientConfig, Error, Secret};
///
/// # fn current_id_token() -> String { String::new() }
/// let config = ClientConfig::new("my-app").header_source(|| async {
///     Ok::<_, Error>(vec![(
///         "proxy-authorization".to_string(),
///         Secret::new(format!("Bearer {}", current_id_token())),
///     )])
/// });
/// ```
///
/// A source that fails returns its own error, such as [`Error::HeaderSource`] with a message that carries no
/// secret; the call is then not made.
pub trait HeaderSource: Send + Sync {
    /// The headers of the next call.
    fn headers(&self) -> HeaderFuture<'_>;
}

impl<F, Fut> HeaderSource for F
where
    F: Fn() -> Fut + Send + Sync,
    Fut: Future<Output = Result<Vec<(String, Secret)>, Error>> + Send + 'static,
{
    fn headers(&self) -> HeaderFuture<'_> {
        Box::pin(self())
    }
}
