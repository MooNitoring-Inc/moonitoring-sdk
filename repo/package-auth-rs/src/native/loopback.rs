//! The one-shot listener on `127.0.0.1` that receives the browser's answer (RFC 8252, section 7.3).

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant;
use url::Url;

use super::request_line::read_request_line;
use crate::{CallbackParams, Error, Secret};

/// How long one connection may take to send its request: a browser sends it at once; a connection that dawdles
/// must not hold the listener.
const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// A listener bound to `127.0.0.1` on a port the operating system picks, never on another interface, so only
/// programs of this computer can reach it. It takes exactly one answer: the request on its path that carries the
/// awaited `state`. Anything else is refused and the wait goes on.
///
/// [`Client::sign_in_with_browser`](crate::Client::sign_in_with_browser) uses it; it is public for an application
/// that drives the steps itself.
pub struct LoopbackListener {
    listener: TcpListener,
    path: String,
    redirect_uri: String,
    done: Option<Url>,
}

/// What one connection ended in.
enum Outcome {
    /// Not the answer awaited: refused, and the listener keeps waiting.
    Refused,
    /// The answer with the awaited `state`.
    Answered(Result<CallbackParams, Error>),
}

impl LoopbackListener {
    /// Binds `127.0.0.1:0` and awaits the answer at `path`, such as `/callback`, with the redirect
    /// `http://127.0.0.1:<port><path>` (`/` gives the redirect without a path). The path is one or more segments of
    /// letters, digits, `-`, `_` and `.`, each after a `/`.
    pub async fn bind_at(path: &str) -> Result<Self, Error> {
        if !valid_path(path) {
            return Err(Error::Configuration(
                "the loopback path is not a plain absolute path".into(),
            ));
        }
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|error| Error::Listener(error.to_string()))?;
        let port = listener
            .local_addr()
            .map_err(|error| Error::Listener(error.to_string()))?
            .port();
        let suffix = if path == "/" { "" } else { path };
        Ok(Self {
            listener,
            path: path.to_string(),
            redirect_uri: format!("http://127.0.0.1:{port}{suffix}"),
            done: None,
        })
    }

    /// Answers the awaited request with `303 See Other` to `done`, a page of your own that says the person can go
    /// back to the app, instead of the listener's short page.
    #[must_use]
    pub fn answering_with_redirect(mut self, done: Url) -> Self {
        self.done = Some(done);
        self
    }

    /// The `redirect_uri` of the authorization request and of the code exchange.
    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// Waits for the one request that carries `state` and returns its parameters, which
    /// [`Client::finish_sign_in`](crate::Client::finish_sign_in) then checks in full. The listener is consumed, so a
    /// second answer finds nobody listening. After `timeout`, [`Error::TimedOut`].
    pub async fn receive(self, state: &Secret, timeout: Duration) -> Result<CallbackParams, Error> {
        let deadline = Instant::now() + timeout;
        loop {
            let (stream, peer) =
                match tokio::time::timeout_at(deadline, self.listener.accept()).await {
                    Err(_) => return Err(Error::TimedOut(timeout)),
                    Ok(Err(error)) => return Err(Error::Listener(error.to_string())),
                    Ok(Ok(accepted)) => accepted,
                };
            match answer(
                stream,
                peer,
                &self.path,
                self.done.as_ref(),
                state,
                deadline,
            )
            .await
            {
                Outcome::Refused => continue,
                Outcome::Answered(result) => return result,
            }
        }
    }
}

/// Reads one request, judges it and answers it.
async fn answer(
    mut stream: TcpStream,
    peer: SocketAddr,
    path: &str,
    done: Option<&Url>,
    state: &Secret,
    deadline: Instant,
) -> Outcome {
    if !peer.ip().is_loopback() {
        // Cannot happen on a socket bound to 127.0.0.1; refused all the same.
        return Outcome::Refused;
    }
    let read_deadline = deadline.min(Instant::now() + READ_TIMEOUT);
    let request = match tokio::time::timeout_at(read_deadline, read_request_line(&mut stream)).await
    {
        Ok(Ok(request)) => request,
        Ok(Err(_)) | Err(_) => {
            respond(&mut stream, 400, "Bad Request", PAGE_NOT_AWAITED).await;
            return Outcome::Refused;
        }
    };
    if request.path != path {
        respond(&mut stream, 404, "Not Found", PAGE_NOT_AWAITED).await;
        return Outcome::Refused;
    }
    match request.single("state") {
        Some(sent) if state.matches(sent) => {}
        _ => {
            tracing::debug!("a request without the awaited state reached the sign-in listener");
            respond(&mut stream, 400, "Bad Request", PAGE_NOT_AWAITED).await;
            return Outcome::Refused;
        }
    }
    let params = CallbackParams::from_query(&request.query);
    let page = if request.single("code").is_some() {
        PAGE_SIGNED_IN
    } else {
        PAGE_FAILED
    };
    match done {
        Some(done) => redirect(&mut stream, done).await,
        None => respond(&mut stream, 200, "OK", page).await,
    }
    Outcome::Answered(params)
}

/// Whether `path` is `/` or `/segment[/segment…]` of unreserved characters, so that it can be compared with a
/// request's path and written into a redirect as it is.
fn valid_path(path: &str) -> bool {
    path == "/"
        || path.strip_prefix('/').is_some_and(|rest| {
            rest.split('/').all(|segment| {
                !segment.is_empty()
                    && segment != "."
                    && segment != ".."
                    && segment.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
                    })
            })
        })
}

const PAGE_SIGNED_IN: &str = "You can close this window and go back to the app.";
const PAGE_FAILED: &str =
    "The sign-in did not complete. You can close this window and go back to the app.";
const PAGE_NOT_AWAITED: &str = "This is not the sign-in the app is waiting for.";

/// Writes `303 See Other` to `location` and closes the connection.
async fn redirect(stream: &mut TcpStream, location: &Url) {
    let response = format!(
        "HTTP/1.1 303 See Other\r\n\
         Location: {location}\r\n\
         Content-Length: 0\r\n\
         Cache-Control: no-store\r\n\
         Referrer-Policy: no-referrer\r\n\
         Connection: close\r\n\r\n"
    );
    write(stream, response).await;
}

/// Writes a small page and closes the connection.
async fn respond(stream: &mut TcpStream, status: u16, reason: &str, message: &str) {
    let body = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Sign-in</title>\
         <style>body{{font-family:system-ui,sans-serif;margin:4rem auto;max-width:32rem;padding:0 1rem}}</style>\
         </head><body><p>{message}</p></body></html>"
    );
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Referrer-Policy: no-referrer\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    write(stream, response).await;
}

/// A browser that went away is no error of ours: failures to write are ignored.
async fn write(stream: &mut TcpStream, response: String) {
    let write = async {
        stream.write_all(response.as_bytes()).await?;
        stream.shutdown().await
    };
    let _ignored = tokio::time::timeout(READ_TIMEOUT, write).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_paths_are_accepted() {
        for good in ["/", "/callback", "/auth/callback", "/a.b-c_d"] {
            assert!(valid_path(good), "{good}");
        }
        for bad in [
            "", "callback", "//", "/a//b", "/..", "/a/../b", "/a?b", "/a b",
        ] {
            assert!(!valid_path(bad), "{bad}");
        }
    }
}
