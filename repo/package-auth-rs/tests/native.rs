//! The native sign-in: the loopback listener and a browser that follows the fake issuer's redirect.

#![cfg(feature = "native")]

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use common::{Fake, SUBJECT};
use moonitoring_auth::{Browser, Error, NativeSignIn};
use url::Url;

/// A browser that lets the fake issuer authorize, then calls the loopback: first with a forged `state` and on
/// another path, which the listener must refuse, then with the real answer.
struct TestBrowser {
    fake: Arc<Fake>,
}

fn get(url: &Url) -> String {
    let mut stream = TcpStream::connect((url.host_str().unwrap(), url.port().unwrap())).unwrap();
    let target = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_string(),
    };
    write!(stream, "GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    response
}

impl Browser for TestBrowser {
    fn open(&self, url: &Url) -> std::io::Result<()> {
        let answer = self.fake.authorize(url);
        let redirect = url
            .query_pairs()
            .find(|(name, _)| name == "redirect_uri")
            .map(|(_, value)| value.into_owned())
            .unwrap();
        std::thread::spawn(move || {
            let mut forged = Url::parse(&redirect).unwrap();
            forged.set_query(Some("code=stolen&state=forged"));
            assert!(get(&forged).starts_with("HTTP/1.1 400"));
            let mut other_path = Url::parse(&redirect).unwrap();
            other_path.set_path("/elsewhere");
            assert!(get(&other_path).starts_with("HTTP/1.1 404"));
            let mut real = Url::parse(&redirect).unwrap();
            real.set_query(Some(&answer));
            assert!(get(&real).starts_with("HTTP/1.1 200"));
        });
        Ok(())
    }
}

/// A browser the person never finishes in.
struct AbandonedBrowser;

impl Browser for AbandonedBrowser {
    fn open(&self, _url: &Url) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn a_native_app_signs_in_through_the_loopback_and_ignores_forged_answers() {
    let fake = Fake::start().await;
    let client = moonitoring_auth::Client::discover(
        moonitoring_auth::ClientConfig::new(common::CLIENT_ID)
            .issuer(moonitoring_auth::Issuer::custom(&fake.issuer).unwrap()),
    )
    .await
    .unwrap();
    let tokens = client
        .sign_in_with_browser(
            NativeSignIn::new()
                .timeout(Duration::from_secs(20))
                .browser(Arc::new(TestBrowser {
                    fake: Arc::clone(&fake),
                })),
        )
        .await
        .unwrap();
    assert_eq!(tokens.id_token_claims().unwrap().subject(), SUBJECT);
}

#[tokio::test]
async fn a_native_sign_in_gives_up_after_its_timeout() {
    let fake = Fake::start().await;
    let client = fake.client().await;
    let result = client
        .sign_in_with_browser(
            NativeSignIn::new()
                .browser(Arc::new(AbandonedBrowser))
                .timeout(Duration::from_millis(200)),
        )
        .await;
    assert!(matches!(result, Err(Error::TimedOut(_))));
}
