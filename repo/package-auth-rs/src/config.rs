//! What the application tells the client about itself.

use std::sync::Arc;
use std::time::Duration;

use crate::{Environment, HeaderSource, Issuer, Secret};

/// The scopes asked for when the application names none: who the person is, their name and their e-mail.
const DEFAULT_SCOPES: [&str; 3] = ["openid", "profile", "email"];

/// The configuration of a [`Client`](crate::Client): the application's registration and the issuer.
///
/// ```
/// use moonitoring_auth::{ClientConfig, Environment, Secret};
///
/// // A web app's server, in production (the default):
/// let config = ClientConfig::new("my-app")
///     .client_secret(Secret::new("loaded from your secret store"))
///     .redirect_uri("https://my-app.example/auth/callback");
///
/// // A native app on stage, which must be chosen on purpose:
/// let config = ClientConfig::new("my-desktop-app").environment(Environment::Stage);
/// ```
#[derive(Debug, Clone)]
#[must_use]
pub struct ClientConfig {
    client_id: String,
    client_secret: Option<Secret>,
    redirect_uri: Option<String>,
    scopes: Vec<String>,
    issuer: Issuer,
    timeout: Duration,
    clock_skew: Duration,
    headers: Vec<(String, Secret)>,
    header_source: Option<SharedSource>,
    act_as_endpoint: Option<String>,
    keys_max_age: Duration,
    keys_max_stale: Duration,
}

/// The application's [`HeaderSource`], shared by every call.
#[derive(Clone)]
pub(crate) struct SharedSource(pub(crate) Arc<dyn HeaderSource>);

impl std::fmt::Debug for SharedSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HeaderSource")
    }
}

impl ClientConfig {
    /// A public client with `client_id`, in production, asking for `openid profile email`.
    pub fn new(client_id: impl Into<String>) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret: None,
            redirect_uri: None,
            scopes: DEFAULT_SCOPES
                .iter()
                .map(|scope| scope.to_string())
                .collect(),
            issuer: Issuer::production(),
            timeout: Duration::from_secs(30),
            clock_skew: Duration::from_secs(60),
            headers: Vec::new(),
            header_source: None,
            act_as_endpoint: None,
            keys_max_age: Duration::from_secs(10 * 60),
            keys_max_stale: Duration::from_secs(24 * 60 * 60),
        }
    }

    /// The client secret of a confidential client (a web app's server). Never give one to an app that runs on the
    /// person's computer or in their browser: it cannot keep it.
    pub fn client_secret(mut self, secret: Secret) -> Self {
        self.client_secret = Some(secret);
        self
    }

    /// The registered redirect URI. A native app using [`Client::sign_in_with_browser`](crate::Client) needs none:
    /// its loopback address is chosen at each sign-in.
    pub fn redirect_uri(mut self, redirect_uri: impl Into<String>) -> Self {
        self.redirect_uri = Some(redirect_uri.into());
        self
    }

    /// The scopes to ask for, replacing `openid profile email`.
    pub fn scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// The MooNitoring environment. Production unless this is called.
    pub fn environment(mut self, environment: Environment) -> Self {
        self.issuer = environment.issuer();
        self
    }

    /// Another issuer, such as a test server of your own ([`Issuer::custom`]).
    pub fn issuer(mut self, issuer: Issuer) -> Self {
        self.issuer = issuer;
        self
    }

    /// How long one HTTP call may take. Thirty seconds unless set.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// How far the clocks of this computer and the issuer may differ when an ID token's times are checked. One
    /// minute unless set.
    pub fn clock_skew(mut self, clock_skew: Duration) -> Self {
        self.clock_skew = clock_skew;
        self
    }

    /// A header sent with every call to the issuer's endpoints, such as the one an app adds to pass the
    /// Identity-Aware Proxy in front of stage. Its value is kept as a secret and marked sensitive.
    pub fn header(mut self, name: impl Into<String>, value: Secret) -> Self {
        self.headers.push((name.into(), value));
        self
    }

    /// Headers made again before every call to the issuer, such as the `Proxy-Authorization` of a gate whose
    /// credential expires ([`HeaderSource`]). They are added after the fixed [`header`](Self::header)s.
    pub fn header_source(mut self, source: impl HeaderSource + 'static) -> Self {
        self.header_source = Some(SharedSource(Arc::new(source)));
        self
    }

    /// The address where a Log in as sign-in gets its code instead of the authorization endpoint: the Console's
    /// `/act-as/authorize` of the environment. Only a first-party web app that MooNitoring launches for Log in as
    /// needs it. It must be `https` (or `http` on a
    /// loopback address, for a loopback issuer); the client refuses anything else when it is built.
    pub fn act_as_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.act_as_endpoint = Some(endpoint.into());
        self
    }

    /// How long the issuer's keys are used before they are fetched again, ahead of the next grant. Ten minutes unless
    /// set. A fetch that fails keeps the last good keys.
    pub fn keys_max_age(mut self, max_age: Duration) -> Self {
        self.keys_max_age = max_age;
        self
    }

    /// How old the issuer's keys may be when the issuer cannot be reached, for a token the application holds
    /// ([`Client::verify_id_token`](crate::Client::verify_id_token)). A day unless set. The answers of a grant are
    /// verified with the keys held, whatever their age.
    pub fn keys_max_stale(mut self, max_stale: Duration) -> Self {
        self.keys_max_stale = max_stale;
        self
    }

    /// The client id.
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// The issuer.
    pub fn issuer_of(&self) -> &Issuer {
        &self.issuer
    }

    pub(crate) fn secret(&self) -> Option<&Secret> {
        self.client_secret.as_ref()
    }

    pub(crate) fn registered_redirect_uri(&self) -> Option<&str> {
        self.redirect_uri.as_deref()
    }

    pub(crate) fn scope_list(&self) -> &[String] {
        &self.scopes
    }

    pub(crate) fn http_timeout(&self) -> Duration {
        self.timeout
    }

    pub(crate) fn extra_headers(&self) -> &[(String, Secret)] {
        &self.headers
    }

    pub(crate) fn skew(&self) -> Duration {
        self.clock_skew
    }

    pub(crate) fn source(&self) -> Option<&SharedSource> {
        self.header_source.as_ref()
    }

    pub(crate) fn keys_age(&self) -> Duration {
        self.keys_max_age
    }

    pub(crate) fn keys_staleness(&self) -> Duration {
        self.keys_max_stale
    }

    pub(crate) fn act_as_address(&self) -> Option<&str> {
        self.act_as_endpoint.as_deref()
    }
}
