//! The whole sign-in of a native app, in one call.

use std::sync::Arc;
use std::time::Duration;

use url::Url;

use super::{Browser, LoopbackListener, SystemBrowser};
use crate::{AuthorizationOptions, Client, Error, Tokens};

/// How long the person has to finish in the browser, unless set.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// How a native app signs a person in: where its loopback listens, how long it waits, which browser opens and
/// what the authorization request asks for.
///
/// ```no_run
/// use moonitoring_auth::{Client, ClientConfig, NativeSignIn};
///
/// # async fn example() -> Result<(), moonitoring_auth::Error> {
/// let client = Client::discover(ClientConfig::new("my-desktop-app")).await?;
/// let tokens = client.sign_in_with_browser(NativeSignIn::new()).await?;
/// // Keep `tokens.refresh_token()` in the operating system's credential store.
/// # Ok(())
/// # }
/// ```
#[must_use]
pub struct NativeSignIn {
    path: String,
    timeout: Duration,
    done: Option<Url>,
    browser: Arc<dyn Browser>,
    options: AuthorizationOptions,
}

impl Default for NativeSignIn {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeSignIn {
    /// A sign-in at `http://127.0.0.1:<port>/callback`, in the system browser, waiting at most ten minutes.
    pub fn new() -> Self {
        Self {
            path: "/callback".into(),
            timeout: DEFAULT_TIMEOUT,
            done: None,
            browser: Arc::new(SystemBrowser),
            options: AuthorizationOptions::default(),
        }
    }

    /// The path of the loopback redirect, as registered for the app (`/callback` unless set).
    pub fn path(mut self, path: impl Into<String>) -> Self {
        self.path = path.into();
        self
    }

    /// How long the person has to finish in the browser.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// A page of your own the browser is sent to once the answer is in, instead of the listener's short page.
    pub fn done_page(mut self, done: Url) -> Self {
        self.done = Some(done);
        self
    }

    /// Another browser than the system's, such as one a test drives.
    pub fn browser(mut self, browser: Arc<dyn Browser>) -> Self {
        self.browser = browser;
        self
    }

    /// What the authorization request asks for, such as `prompt=login`. Its redirect URI is replaced by the
    /// loopback address.
    pub fn options(mut self, options: AuthorizationOptions) -> Self {
        self.options = options;
        self
    }
}

impl Client {
    /// Signs a person in from a native app (RFC 8252): listens on a random port of `127.0.0.1`, opens the system
    /// browser at the authorization endpoint with PKCE, `state` and `nonce`, takes only the answer with that
    /// `state`, checks it and exchanges the code. The app never sees the password. Feature `native`.
    pub async fn sign_in_with_browser(&self, sign_in: NativeSignIn) -> Result<Tokens, Error> {
        let mut listener = LoopbackListener::bind_at(&sign_in.path).await?;
        if let Some(done) = sign_in.done {
            listener = listener.answering_with_redirect(done);
        }
        let request = self.authorization_request(
            sign_in
                .options
                .redirect_uri(listener.redirect_uri().to_string()),
        )?;
        let (url, pending) = request.into_parts();
        // Opening a browser starts a process: a blocking call, kept off the runtime's threads.
        let browser = Arc::clone(&sign_in.browser);
        tokio::task::spawn_blocking(move || browser.open(&url))
            .await
            .map_err(|error| Error::Browser(error.to_string()))?
            .map_err(|error| Error::Browser(error.to_string()))?;
        let callback = listener.receive(pending.state(), sign_in.timeout).await?;
        self.finish_sign_in(&pending, &callback).await
    }
}
