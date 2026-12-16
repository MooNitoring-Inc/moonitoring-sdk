//! Values sealed with AES-256-GCM: encrypted and authenticated with the server's key, so the browser keeps them
//! without being able to read or change them. Ported from the Farm Dashboard's server.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use super::WebSession;
use super::session::SealedSession;
use crate::{Error, PendingAuthorization, Secret};

/// The length of the AES-GCM nonce that starts every sealed value.
const NONCE_BYTES: usize = 12;

/// The largest sealed value: a browser keeps a cookie of at most 4096 bytes, its name and attributes included.
const MAX_SEALED: usize = 3800;

/// How long a sign-in may take at the issuer: after it, its cookie no longer opens.
const SIGN_IN_LIFETIME: Duration = Duration::from_secs(10 * 60);

/// Bound into every sealed session, so a value sealed for another purpose with the same key never opens as one.
const SESSION: &[u8] = b"moonitoring-auth-session-v1";

/// Bound into every sealed sign-in on its way.
const SIGN_IN: &[u8] = b"moonitoring-auth-sign-in-v1";

/// A pending sign-in as sealed.
#[derive(Serialize, Deserialize)]
struct SealedSignIn {
    state: String,
    nonce: Option<String>,
    verifier: String,
    redirect_uri: String,
    return_to: String,
    started_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    act_as_session: Option<String>,
}

impl Drop for SealedSignIn {
    fn drop(&mut self) {
        self.state.zeroize();
        self.nonce.zeroize();
        self.verifier.zeroize();
    }
}

/// Seals the cookies of a web app's server with a key of 32 bytes that only the server holds, the same on every
/// instance so any of them can open what another sealed. Keep the key in your secret store; changing it signs
/// everyone out.
pub struct CookieSealer {
    cipher: Aes256Gcm,
}

impl std::fmt::Debug for CookieSealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CookieSealer(redacted)")
    }
}

impl CookieSealer {
    /// A sealer with `key`, which must be exactly 32 random bytes.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        if key.len() != 32 {
            return Err(Error::Configuration(
                "the cookie key must be 32 bytes".into(),
            ));
        }
        Ok(Self {
            cipher: Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key)),
        })
    }

    /// Seals a sign-in on its way and the page to return to, for the cookie the callback reads. It opens for ten
    /// minutes.
    pub fn seal_sign_in(
        &self,
        pending: &PendingAuthorization,
        return_to: &str,
    ) -> Result<String, Error> {
        let sealed = SealedSignIn {
            state: pending.state().expose().to_string(),
            nonce: pending.nonce().map(|nonce| nonce.expose().to_string()),
            verifier: pending.verifier().expose().to_string(),
            redirect_uri: pending.redirect_uri().to_string(),
            return_to: super::safe_return_to(Some(return_to)),
            started_at: now(),
            act_as_session: pending.act_as_session().map(str::to_string),
        };
        self.seal(&sealed, SIGN_IN)
    }

    /// Opens a sealed sign-in: the pending sign-in and the page to return to, or `None` when the value was changed,
    /// sealed with another key or for another purpose, or is older than ten minutes.
    pub fn open_sign_in(&self, sealed: &str) -> Option<(PendingAuthorization, String)> {
        let opened: SealedSignIn = self.open(sealed, SIGN_IN)?;
        let age = now().checked_sub(opened.started_at)?;
        if age >= SIGN_IN_LIFETIME.as_secs() {
            return None;
        }
        let mut pending = PendingAuthorization::restore(
            Secret::new(opened.state.as_str()),
            opened.nonce.as_deref().map(Secret::new),
            Secret::new(opened.verifier.as_str()),
            opened.redirect_uri.as_str(),
        );
        if let Some(session) = &opened.act_as_session {
            pending = pending.for_act_as(session.as_str());
        }
        Some((pending, opened.return_to.clone()))
    }

    /// Seals the person's session for the session cookie.
    pub fn seal_session(&self, session: &WebSession) -> Result<String, Error> {
        self.seal(&session.to_sealed(), SESSION)
    }

    /// Opens the session cookie, or `None` when it was changed or sealed with another key or purpose.
    pub fn open_session(&self, sealed: &str) -> Option<WebSession> {
        let opened: SealedSession = self.open(sealed, SESSION)?;
        Some(WebSession::from_sealed(opened))
    }

    fn seal(&self, value: &impl Serialize, purpose: &[u8]) -> Result<String, Error> {
        let mut plain = serde_json::to_vec(value)
            .map_err(|error| Error::Configuration(format!("sealing a cookie: {error}")))?;
        let mut nonce = [0u8; NONCE_BYTES];
        getrandom::fill(&mut nonce).map_err(|_| Error::Random)?;
        let sealed = self.cipher.encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: purpose,
            },
        );
        plain.zeroize();
        let sealed = sealed.map_err(|_| Error::Configuration("sealing a cookie failed".into()))?;
        let mut value = nonce.to_vec();
        value.extend_from_slice(&sealed);
        let encoded = URL_SAFE_NO_PAD.encode(value);
        if encoded.len() > MAX_SEALED {
            return Err(Error::Configuration(
                "the sealed cookie is larger than a cookie holds".into(),
            ));
        }
        Ok(encoded)
    }

    fn open<T: DeserializeOwned>(&self, sealed: &str, purpose: &[u8]) -> Option<T> {
        if sealed.len() > MAX_SEALED {
            return None;
        }
        let value = URL_SAFE_NO_PAD.decode(sealed).ok()?;
        if value.len() <= NONCE_BYTES {
            return None;
        }
        let (nonce, encrypted) = value.split_at(NONCE_BYTES);
        let mut plain = self
            .cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: encrypted,
                    aad: purpose,
                },
            )
            .ok()?;
        let opened = serde_json::from_slice(&plain).ok();
        plain.zeroize();
        opened
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending() -> PendingAuthorization {
        PendingAuthorization::restore(
            Secret::new("state"),
            Some(Secret::new("nonce")),
            Secret::new("verifier"),
            "https://app.example/auth/callback",
        )
    }

    #[test]
    fn a_sealed_sign_in_opens_with_the_same_key_only() {
        let sealer = CookieSealer::new(&[7; 32]).unwrap();
        let sealed = sealer.seal_sign_in(&pending(), "/herd").unwrap();
        assert!(!sealed.contains("verifier"));
        let (opened, return_to) = sealer.open_sign_in(&sealed).unwrap();
        assert!(opened.state().matches("state"));
        assert_eq!(return_to, "/herd");
        assert!(
            CookieSealer::new(&[8; 32])
                .unwrap()
                .open_sign_in(&sealed)
                .is_none()
        );
    }

    #[test]
    fn a_changed_or_junk_value_does_not_open() {
        let sealer = CookieSealer::new(&[7; 32]).unwrap();
        let sealed = sealer.seal_sign_in(&pending(), "/").unwrap();
        let mut bytes = URL_SAFE_NO_PAD.decode(&sealed).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        assert!(
            sealer
                .open_sign_in(&URL_SAFE_NO_PAD.encode(bytes))
                .is_none()
        );
        for junk in ["", "x", "not base64 !", &"A".repeat(MAX_SEALED + 1)] {
            assert!(sealer.open_sign_in(junk).is_none(), "{junk}");
        }
    }

    #[test]
    fn a_sign_in_never_opens_as_a_session_and_an_open_redirect_is_dropped() {
        let sealer = CookieSealer::new(&[7; 32]).unwrap();
        let sealed = sealer.seal_sign_in(&pending(), "//evil.example").unwrap();
        assert!(sealer.open_session(&sealed).is_none());
        assert_eq!(sealer.open_sign_in(&sealed).unwrap().1, "/");
    }

    #[test]
    fn a_log_in_as_sign_in_keeps_its_session_and_a_session_of_another_shape_does_not_open() {
        let sealer = CookieSealer::new(&[7; 32]).unwrap();
        let session = "1b4e28ba-2fa1-41d2-883f-0016d3cca427";
        let sealed = sealer
            .seal_sign_in(&pending().for_act_as(session), "/")
            .unwrap();
        let (opened, _) = sealer.open_sign_in(&sealed).unwrap();
        assert_eq!(opened.act_as_session(), Some(session));

        // Without saying where its person came from, a session does not open: the person signs in again.
        let without = serde_json::json!({
            "access_token": "at", "refresh_token": "rt", "expires_at": 1, "subject": "person-1"
        });
        let sealed = sealer.seal(&without, SESSION).unwrap();
        assert!(sealer.open_session(&sealed).is_none());

        // With it, the optional members may be absent.
        let mut minimal = without;
        minimal["subject_from_access_token"] = false.into();
        let opened = sealer
            .open_session(&sealer.seal(&minimal, SESSION).unwrap())
            .unwrap();
        assert_eq!(opened.subject(), "person-1");
        assert_eq!(opened.active_organization(), None);
        assert!(opened.act_as().is_none());
        assert!(!opened.has_ended());
        assert_eq!(opened.app_data::<serde_json::Value>(), None);
    }

    #[test]
    fn the_key_must_be_32_bytes() {
        assert!(CookieSealer::new(&[0; 16]).is_err());
    }
}
