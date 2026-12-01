//! The issuer's public keys (JWKS), fetched once and kept for a while.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::{Jwk, JwkSet};
use jsonwebtoken::{Algorithm, DecodingKey};
use url::Url;

use crate::http::{self, Auth};
use crate::{Error, IdTokenError};

/// How long the keys are used before they are fetched again.
const FRESH_FOR: Duration = Duration::from_secs(10 * 60);

/// The shortest time between two fetches caused by a key this client does not know, so that tokens with made-up
/// key ids cannot make it call the issuer on every request.
const MIN_REFETCH: Duration = Duration::from_secs(30);

/// The keys, and when they were fetched.
struct Fetched {
    keys: Arc<JwkSet>,
    at: Instant,
}

/// The cache of the issuer's keys. The lock is held only to read or replace the keys, never during a fetch.
pub(crate) struct JwksCache {
    uri: Option<Url>,
    fetched: Mutex<Option<Fetched>>,
}

impl JwksCache {
    /// A cache of the keys at `uri`; with none, every ID token is refused.
    pub(crate) fn new(uri: Option<Url>) -> Self {
        Self {
            uri,
            fetched: Mutex::new(None),
        }
    }

    /// The key that verifies a token signed with `alg` by the key `kid`: from the cache while it is fresh, else
    /// fetched again; a key the cache does not know is fetched again at most every [`MIN_REFETCH`].
    pub(crate) async fn key_for(
        &self,
        client: &reqwest::Client,
        kid: Option<&str>,
        alg: Algorithm,
    ) -> Result<DecodingKey, Error> {
        let cached = self.cached();
        if let Some((keys, at)) = &cached
            && at.elapsed() < FRESH_FOR
        {
            if let Some(key) = select(keys, kid, alg)? {
                return Ok(key);
            }
            if at.elapsed() < MIN_REFETCH {
                return Err(IdTokenError::UnknownKey.into());
            }
        }
        let keys = self.fetch(client).await?;
        select(&keys, kid, alg)?.ok_or_else(|| IdTokenError::UnknownKey.into())
    }

    fn cached(&self) -> Option<(Arc<JwkSet>, Instant)> {
        let fetched = self
            .fetched
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        fetched
            .as_ref()
            .map(|fetched| (Arc::clone(&fetched.keys), fetched.at))
    }

    async fn fetch(&self, client: &reqwest::Client) -> Result<Arc<JwkSet>, Error> {
        let uri = self
            .uri
            .as_ref()
            .ok_or_else(|| Error::Discovery("the issuer publishes no jwks_uri".into()))?;
        let keys: Arc<JwkSet> = Arc::new(http::get_json(client, "jwks", uri, Auth::None).await?);
        let mut fetched = self
            .fetched
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *fetched = Some(Fetched {
            keys: Arc::clone(&keys),
            at: Instant::now(),
        });
        Ok(keys)
    }
}

/// The key of `kid` for `alg`. Without a `kid`, the only key of the set that fits `alg`.
fn select(keys: &JwkSet, kid: Option<&str>, alg: Algorithm) -> Result<Option<DecodingKey>, Error> {
    let candidate = match kid {
        Some(kid) => keys.find(kid),
        None => {
            let mut fitting = keys.keys.iter().filter(|jwk| fits(jwk, alg));
            match (fitting.next(), fitting.next()) {
                (Some(only), None) => Some(only),
                _ => None,
            }
        }
    };
    let Some(jwk) = candidate else {
        return Ok(None);
    };
    if !fits(jwk, alg) {
        return Err(IdTokenError::UnknownKey.into());
    }
    DecodingKey::from_jwk(jwk)
        .map(Some)
        .map_err(|_| IdTokenError::UnknownKey.into())
}

/// Whether `jwk` can verify `alg`: the same family of keys, for signatures, and the same algorithm when it names one.
fn fits(jwk: &Jwk, alg: Algorithm) -> bool {
    use jsonwebtoken::AlgorithmFamily;
    use jsonwebtoken::jwk::{AlgorithmParameters, PublicKeyUse};
    let family_fits = matches!(
        (&jwk.algorithm, alg.family()),
        (AlgorithmParameters::EllipticCurve(_), AlgorithmFamily::Ec)
            | (AlgorithmParameters::RSA(_), AlgorithmFamily::Rsa)
            | (AlgorithmParameters::OctetKeyPair(_), AlgorithmFamily::Ed)
    );
    let use_fits = !matches!(jwk.common.public_key_use, Some(PublicKeyUse::Encryption));
    let alg_fits = match jwk.common.key_algorithm {
        None => true,
        // Both print the JOSE name, such as `ES256`.
        Some(named) => named.to_string() == format!("{alg:?}"),
    };
    family_fits && use_fits && alg_fits
}
