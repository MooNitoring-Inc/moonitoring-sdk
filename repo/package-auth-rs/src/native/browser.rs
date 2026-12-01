//! Opening the sign-in page in the system browser.

use url::Url;

/// Opens the sign-in page. RFC 8252 asks for the **system browser**, never a view embedded in the app: the person
/// types their password where the app cannot read it, and finds the session they already have.
///
/// [`SystemBrowser`] is the default; an app may give its own, for instance one that also shows the address so the
/// person can copy it, and tests give one that follows the redirect of a fake issuer.
pub trait Browser: Send + Sync {
    /// Opens `url` and returns at once, without waiting for the person. The address carries the `state`, the
    /// `nonce` and the PKCE challenge: do not log it.
    fn open(&self, url: &Url) -> std::io::Result<()>;
}

/// The browser the operating system opens web addresses with.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemBrowser;

impl Browser for SystemBrowser {
    fn open(&self, url: &Url) -> std::io::Result<()> {
        webbrowser::open(url.as_str())
    }
}
