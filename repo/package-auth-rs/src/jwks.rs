//! The issuer's public keys (JWKS): fetched before a grant when they are old, the last good ones kept when a fetch
//! fails, so that verifying a grant's answer never depends on the network for a key already known.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::{Jwk, JwkSet};
use jsonwebtoken::{Algorithm, DecodingKey};
use url::Url;

use crate::http::{Auth, Http};
use crate::{Error, IdTokenError};

/// The shortest time between two fetches caused by a key unknown in a token the application holds, so that tokens
/// with made-up key ids cannot make it call the issuer on every request.
const MIN_REFETCH: Duration = Duration::from_secs(30);

/// After a failed fetch with keys cached, no fetch for this long, doubled at each failure in a row up to
/// [`MAX_PAUSE`]: during an outage the cached keys serve without waiting.
const FIRST_PAUSE: Duration = Duration::from_secs(30);
const MAX_PAUSE: Duration = Duration::from_secs(10 * 60);

/// The longest a fetch may take when keys are cached: they can serve meanwhile.
const CACHED_TIMEOUT: Duration = Duration::from_secs(2);

/// Which token a key verifies.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Lookup {
    /// The answer of a grant: a held key serves whatever its age, an unknown one is fetched once more at once.
    Grant,
    /// A token the application holds: held keys serve for `max_stale` at most, and an unknown key is fetched again
    /// only after [`MIN_REFETCH`] and outside a pause.
    Held {
        /// How old the held keys may be.
        max_stale: Duration,
    },
}

/// The last good keys.
struct Keys {
    set: Arc<JwkSet>,
    fetched_at: Instant,
    /// When the fetch that brought them started: only a fetch that started later replaces them.
    started_at: Instant,
}

/// The last fetch tried.
struct Attempt {
    started_at: Instant,
    finished_at: Instant,
    /// Why it failed, when it did.
    failure: Option<String>,
}

#[derive(Default)]
struct State {
    keys: Option<Keys>,
    attempt: Option<Attempt>,
    /// Failed fetches in a row with keys cached, and until when no fetch is tried.
    failures: u32,
    paused_until: Option<Instant>,
}

impl State {
    fn paused(&self) -> bool {
        self.paused_until
            .is_some_and(|until| Instant::now() < until)
    }
}

/// The cache of the issuer's keys. The state's lock is held only to read or change it; `fetching` lets one fetch
/// run at a time, which callers that ask meanwhile share.
pub(crate) struct JwksCache {
    uri: Option<Url>,
    max_age: Duration,
    timeout: Duration,
    state: Mutex<State>,
    fetching: tokio::sync::Mutex<()>,
}

impl JwksCache {
    /// A cache of the keys at `uri`, used for `max_age` before they are fetched again ahead of a grant, fetched within
    /// `timeout`; with no `uri`, every token is refused.
    pub(crate) fn new(uri: Option<Url>, max_age: Duration, timeout: Duration) -> Self {
        Self {
            uri,
            max_age,
            timeout,
            state: Mutex::new(State::default()),
            fetching: tokio::sync::Mutex::new(()),
        }
    }

    /// Before a grant, or before verifying a token the application holds: fetches the keys when there are none or
    /// they are older than the maximum age, unless a pause after a failed fetch is running. A fetch that fails keeps
    /// the last good keys; with none at all it stops here, before the grant is sent, so a refresh token is never
    /// spent on an answer that cannot be verified.
    pub(crate) async fn prepare(&self, http: &Http) -> Result<(), Error> {
        if self.uri.is_none() {
            return Ok(());
        }
        let (held, fresh, paused) = {
            let state = self.state();
            let held = state.keys.is_some();
            let fresh = state
                .keys
                .as_ref()
                .is_some_and(|keys| keys.fetched_at.elapsed() < self.max_age);
            (held, fresh, state.paused())
        };
        if fresh || (held && paused) {
            return Ok(());
        }
        match self.fetch(http, true).await {
            Ok(_) => Ok(()),
            Err(Error::KeysUnavailable { .. }) if held => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// The key that verifies a token signed with `alg` by the key `kid`, by the rules of `lookup`.
    pub(crate) async fn key_for(
        &self,
        http: &Http,
        kid: Option<&str>,
        alg: Algorithm,
        lookup: Lookup,
    ) -> Result<DecodingKey, Error> {
        if self.uri.is_none() {
            return Err(Error::Discovery("the issuer publishes no jwks_uri".into()));
        }
        let max_stale = match lookup {
            Lookup::Grant => None,
            Lookup::Held { max_stale } => Some(max_stale),
        };
        let held = {
            let state = self.state();
            state
                .keys
                .as_ref()
                .filter(|keys| max_stale.is_none_or(|limit| keys.fetched_at.elapsed() <= limit))
                .map(|keys| Arc::clone(&keys.set))
        };
        if let Some(set) = &held
            && let Some(key) = select(set, kid, alg)?
        {
            return Ok(key);
        }
        if max_stale.is_none() {
            // The answer of a grant: its refresh token is already rotated, so the keys are fetched once more now.
            let set = self.fetch(http, false).await?;
            return select(&set, kid, alg)?.ok_or_else(|| {
                keys_unavailable("the token's key is not among the issuer's keys".into())
            });
        }
        let may_fetch = {
            let state = self.state();
            !state.paused()
                && state
                    .attempt
                    .as_ref()
                    .is_none_or(|attempt| attempt.finished_at.elapsed() >= MIN_REFETCH)
        };
        if may_fetch
            && let Ok(set) = self.fetch(http, true).await
            && let Some(key) = select(&set, kid, alg)?
        {
            return Ok(key);
        }
        let state = self.state();
        match (&state.attempt, held) {
            (
                Some(Attempt {
                    failure: Some(detail),
                    ..
                }),
                _,
            ) => Err(keys_unavailable(detail.clone())),
            (_, None) if state.keys.is_some() => Err(keys_unavailable(
                "the issuer's keys are older than allowed and could not be fetched".into(),
            )),
            _ => Err(IdTokenError::UnknownKey.into()),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Fetches the keys, one fetch at a time: a caller that waited while another fetch ran takes its result. The
    /// fetch after a grant's unknown key does not `join` one already running, which may not hold the new key. Every
    /// failure, whatever it is (unreachable, a timeout, a status such as a proxy's 401, an answer that is not a key
    /// set), is [`Error::KeysUnavailable`]; an error of the application's header source is passed on as it came.
    async fn fetch(&self, http: &Http, join: bool) -> Result<Arc<JwkSet>, Error> {
        let uri = self
            .uri
            .as_ref()
            .ok_or_else(|| Error::Discovery("the issuer publishes no jwks_uri".into()))?;
        let asked = Instant::now();
        let _one_at_a_time = self.fetching.lock().await;
        let timeout = {
            let state = self.state();
            // A fetch that ran while this caller waited gives its result: one that started after it asked, or, when
            // `join`, one already running when it asked.
            if let Some(attempt) = &state.attempt
                && (attempt.started_at >= asked || (join && attempt.finished_at >= asked))
            {
                return match (&attempt.failure, &state.keys) {
                    (Some(detail), _) => Err(keys_unavailable(detail.clone())),
                    (None, Some(keys)) => Ok(Arc::clone(&keys.set)),
                    (None, None) => Err(keys_unavailable("no keys were fetched".into())),
                };
            }
            if state.keys.is_some() {
                self.timeout.min(CACHED_TIMEOUT)
            } else {
                self.timeout
            }
        };
        let started_at = Instant::now();
        let fetched: Result<JwkSet, Error> =
            http.get_json_within("jwks", uri, Auth::None, timeout).await;
        // The application's own header source failed: its error, as it came, and no fetch was tried.
        if let Err(error @ Error::HeaderSource(_)) = fetched {
            return Err(error);
        }
        let finished_at = Instant::now();
        let mut state = self.state();
        match fetched {
            Ok(set) => {
                let set = Arc::new(set);
                if state
                    .keys
                    .as_ref()
                    .is_none_or(|keys| started_at > keys.started_at)
                {
                    state.keys = Some(Keys {
                        set: Arc::clone(&set),
                        fetched_at: finished_at,
                        started_at,
                    });
                }
                state.attempt = Some(Attempt {
                    started_at,
                    finished_at,
                    failure: None,
                });
                state.failures = 0;
                state.paused_until = None;
                Ok(set)
            }
            Err(error) => {
                let detail = error.to_string();
                state.attempt = Some(Attempt {
                    started_at,
                    finished_at,
                    failure: Some(detail.clone()),
                });
                if state.keys.is_some() {
                    state.failures = state.failures.saturating_add(1);
                    let pause = FIRST_PAUSE
                        .saturating_mul(1 << state.failures.saturating_sub(1).min(16))
                        .min(MAX_PAUSE);
                    state.paused_until = Some(finished_at + pause);
                }
                Err(keys_unavailable(detail))
            }
        }
    }

    /// When no fetch will be tried before, after failed fetches with keys cached (for the tests).
    #[cfg(test)]
    fn pause(&self) -> Option<Duration> {
        self.state()
            .paused_until
            .map(|until| until.saturating_duration_since(Instant::now()))
    }
}

fn keys_unavailable(detail: String) -> Error {
    Error::KeysUnavailable {
        detail,
        refresh_token: None,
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A port of this computer nobody listens on: connections are refused at once.
    async fn closed_port() -> Url {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        Url::parse(&format!("http://127.0.0.1:{port}/jwks")).unwrap()
    }

    /// A keys endpoint that answers `body` to every connection.
    async fn serving(body: &'static str) -> Url {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buffer = [0u8; 2048];
                let _ = stream.read(&mut buffer).await;
                let answer = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(answer.as_bytes()).await;
            }
        });
        Url::parse(&format!("http://127.0.0.1:{port}/jwks")).unwrap()
    }

    fn http() -> Http {
        Http::build(Duration::from_secs(2), &[], None).unwrap()
    }

    fn held(cache: &JwksCache, started_at: Instant) {
        cache.state().keys = Some(Keys {
            set: Arc::new(JwkSet { keys: Vec::new() }),
            fetched_at: Instant::now(),
            started_at,
        });
    }

    #[tokio::test]
    async fn the_pause_after_failed_fetches_doubles_up_to_ten_minutes() {
        let cache = JwksCache::new(
            Some(closed_port().await),
            Duration::ZERO,
            Duration::from_secs(2),
        );
        held(&cache, Instant::now());
        let http = http();
        let mut pauses = Vec::new();
        for _ in 0..7 {
            assert!(cache.fetch(&http, true).await.is_err());
            pauses.push(cache.pause().unwrap().as_secs());
        }
        let expected = [30, 60, 120, 240, 480, 600, 600];
        for (pause, expected) in pauses.iter().zip(expected) {
            assert!((expected - 1..=expected).contains(pause), "{pauses:?}");
        }
        // During the pause, prepare uses the held keys without trying.
        assert!(cache.prepare(&http).await.is_ok());
    }

    #[tokio::test]
    async fn a_fetch_never_replaces_keys_a_later_fetch_stored() {
        let set = r#"{"keys":[{"kty":"EC","crv":"P-256","x":"iaXyxEsRhy-uTiwbreu_4YoBTzW2U4Bi_NcJqLR9sAw","y":"2k0e5Ynqt0P8alAsxDOdVkmiuA9svQHBS6HisLRrLKE","use":"sig","alg":"ES256","kid":"issuer-key"}]}"#;
        let cache = JwksCache::new(
            Some(serving(set).await),
            Duration::ZERO,
            Duration::from_secs(2),
        );
        // Keys a fetch stored that started after the one about to run.
        held(&cache, Instant::now() + Duration::from_secs(3600));
        let fetched = cache.fetch(&http(), true).await.unwrap();
        assert_eq!(fetched.keys.len(), 1, "the fetch itself succeeded");
        assert!(
            cache.state().keys.as_ref().unwrap().set.keys.is_empty(),
            "the later keys stay"
        );
        // With no later keys, a fetch stores what it got.
        held(&cache, Instant::now() - Duration::from_secs(1));
        cache.fetch(&http(), true).await.unwrap();
        assert_eq!(cache.state().keys.as_ref().unwrap().set.keys.len(), 1);
    }
}
