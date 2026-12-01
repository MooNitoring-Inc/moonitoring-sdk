//! Proof Key for Code Exchange (PKCE, RFC 7636) with the `S256` method.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

use crate::{Error, Secret};

/// A PKCE verifier and its challenge. The challenge goes to the authorization endpoint in the browser; the verifier
/// stays with the application and goes only to the token endpoint, so a code stolen on its way back is worth
/// nothing without it.
#[must_use]
pub struct Pkce {
    verifier: Secret,
    challenge: String,
}

impl Pkce {
    /// A new verifier of 32 random bytes (43 characters, the shortest RFC 7636 allows) and its challenge.
    pub fn generate() -> Result<Self, Error> {
        let verifier = Secret::random(32)?;
        let challenge = challenge_of(verifier.expose());
        Ok(Self {
            verifier,
            challenge,
        })
    }

    /// What the token endpoint receives as `code_verifier`.
    pub fn verifier(&self) -> &Secret {
        &self.verifier
    }

    /// What the authorization endpoint receives as `code_challenge`, with `code_challenge_method=S256`.
    pub fn challenge(&self) -> &str {
        &self.challenge
    }

    /// Splits the pair, keeping the verifier.
    pub(crate) fn into_verifier(self) -> Secret {
        self.verifier
    }
}

impl std::fmt::Debug for Pkce {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pkce")
            .field("challenge", &self.challenge)
            .finish_non_exhaustive()
    }
}

/// `BASE64URL(SHA256(verifier))`, without padding.
pub(crate) fn challenge_of(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_challenge_is_the_one_of_rfc_7636_appendix_b() {
        assert_eq!(
            challenge_of("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn a_generated_pair_matches_and_the_verifier_has_a_legal_length() {
        let pkce = Pkce::generate().unwrap();
        let verifier = pkce.verifier().expose();
        assert!((43..=128).contains(&verifier.len()));
        assert_eq!(pkce.challenge(), challenge_of(verifier));
        assert!(!format!("{pkce:?}").contains(verifier));
    }
}
