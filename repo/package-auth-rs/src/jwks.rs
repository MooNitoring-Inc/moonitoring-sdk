//! The issuer's public keys (JWKS): fetched before a grant when they are old, and the last good ones kept when a
//! fetch fails, so that verifying a grant's answer never depends on the network for a key already known.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::{Jwk, JwkSet};
use jsonwebtoken::{Algorithm, DecodingKey};
use url::Url;

use crate::http::{Auth, Http};
use crate::{Error, IdTokenError};

/// The shortest time between two fetches caused by a key this client does not know, so that tokens with made-up
/// key ids cannot make it call the issuer on every request.
const MIN_REFETCH: Duration = Duration::from_secs(30);

/// The last good keys, and the last fetch attempt.
#[derive(Default)]
struct State {
    keys: Option<(Arc<JwkSet>, Instant)>,
    /// When the last fetch was tried, and why it failed when it did.
    attempt: Option<(Instant, Option<String>)>,
}

/// The cache of the issuer's keys. The lock is held only to read or replace the state, never during a fetch.
pub(crate) struct JwksCache {
    uri: Option<Url>,
    max_age: Duration,
    state: Mutex<State>,
}

impl JwksCache {
    /// A cache of the keys at `uri`, used for `max_age` before they are fetched again; with no `uri`, every token is
    /// refused.
    pub(crate) fn new(uri: Option<Url>, max_age: Duration) -> Self {
        Self {
            uri,
            max_age,
            state: Mutex::new(State::default()),
        }
    }

    /// Before a grant whose answer is verified: fetches the keys when there are none or they are older than the
    /// maximum age. A fetch that fails keeps the last good keys; with none at all it stops here, before the grant is
    /// sent, so a refresh token is never spent on an answer that cannot be verified.
    pub(crate) async fn prepare(&self, http: &Http) -> Result<(), Error> {
        if self.uri.is_none() {
            return Ok(());
        }
        let current = self.state().keys.clone();
        if current
            .as_ref()
            .is_some_and(|(_, at)| at.elapsed() < self.max_age)
        {
            return Ok(());
        }
        match self.fetch(http).await {
            Ok(_) => Ok(()),
            Err(_) if current.is_some() => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// The key that verifies a token signed with `alg` by the key `kid`: a key the cache holds is used whatever its
    /// age; an unknown one is fetched again at most every [`MIN_REFETCH`]. When it is still unknown, the refusal is
    /// the failed fetch, if the last one failed, or an unknown key.
    pub(crate) async fn key_for(
        &self,
        http: &Http,
        kid: Option<&str>,
        alg: Algorithm,
    ) -> Result<DecodingKey, Error> {
        if self.uri.is_none() {
            return Err(Error::Discovery("the issuer publishes no jwks_uri".into()));
        }
        let (keys, attempt) = {
            let state = self.state();
            (state.keys.clone(), state.attempt.clone())
        };
        if let Some((keys, _)) = &keys
            && let Some(key) = select(keys, kid, alg)?
        {
            return Ok(key);
        }
        let may_fetch = attempt
            .as_ref()
            .is_none_or(|(at, _)| at.elapsed() >= MIN_REFETCH);
        if may_fetch
            && let Ok(keys) = self.fetch(http).await
            && let Some(key) = select(&keys, kid, alg)?
        {
            return Ok(key);
        }
        match &self.state().attempt {
            Some((_, Some(detail))) => Err(keys_unavailable(detail.clone())),
            _ => Err(IdTokenError::UnknownKey.into()),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Fetches the keys and records the attempt. Every failure, whatever it is (unreachable, a status such as a
    /// proxy's 401, an answer that is not a key set), is [`Error::KeysUnavailable`]; an error of the application's
    /// header source is passed on as it came.
    async fn fetch(&self, http: &Http) -> Result<Arc<JwkSet>, Error> {
        let uri = self
            .uri
            .as_ref()
            .ok_or_else(|| Error::Discovery("the issuer publishes no jwks_uri".into()))?;
        let fetched: Result<JwkSet, Error> = http.get_json("jwks", uri, Auth::None).await;
        // The application's own header source failed: its error, as it came, and no fetch was tried.
        if let Err(error @ Error::HeaderSource(_)) = fetched {
            return Err(error);
        }
        let now = Instant::now();
        let mut state = self.state();
        match fetched {
            Ok(keys) => {
                let keys = Arc::new(keys);
                state.keys = Some((Arc::clone(&keys), now));
                state.attempt = Some((now, None));
                Ok(keys)
            }
            Err(error) => {
                let detail = error.to_string();
                state.attempt = Some((now, Some(detail.clone())));
                Err(keys_unavailable(detail))
            }
        }
    }
}

fn keys_unavailable(detail: String) -> Error {
    Error::KeysUnavailable {
        detail,
        tokens: None,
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
