//! Reading the one line of an HTTP request the listener needs.
//!
//! Ported from MooNitoring's own native sign-in.

use std::collections::HashMap;

use tokio::io::{AsyncRead, AsyncReadExt};

/// The largest request the listener reads: the redirect is a few hundred bytes, a browser adds headers.
const MAX_REQUEST_BYTES: usize = 8 * 1024;

/// Why a request was not read.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum BadRequest {
    /// The connection closed before the headers ended, or failed.
    Incomplete,
    /// The headers are longer than [`MAX_REQUEST_BYTES`].
    TooLarge,
    /// Not a `GET` of HTTP/1.x.
    NotAGet,
}

/// The path and query parameters of a `GET`.
#[derive(Debug)]
pub(super) struct RequestLine {
    pub(super) path: String,
    /// The query string as sent, without the `?`.
    pub(super) query: String,
    /// Every value of every parameter, in order: a parameter sent twice is seen twice.
    pub(super) parameters: HashMap<String, Vec<String>>,
}

impl RequestLine {
    /// The value of a parameter sent exactly once.
    pub(super) fn single(&self, name: &str) -> Option<&str> {
        match self.parameters.get(name).map(Vec::as_slice) {
            Some([value]) => Some(value),
            _ => None,
        }
    }
}

/// Reads the request headers and parses their first line, `GET /path?query HTTP/1.1`. The body, if any, is
/// ignored: the browser's answer is all in the query.
pub(super) async fn read_request_line<R: AsyncRead + Unpin>(
    stream: &mut R,
) -> Result<RequestLine, BadRequest> {
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    while !buffer.windows(4).any(|window| window == b"\r\n\r\n") {
        if buffer.len() > MAX_REQUEST_BYTES {
            return Err(BadRequest::TooLarge);
        }
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|_| BadRequest::Incomplete)?;
        if read == 0 {
            return Err(BadRequest::Incomplete);
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    let first_line = buffer
        .split(|&byte| byte == b'\r')
        .next()
        .and_then(|line| std::str::from_utf8(line).ok())
        .ok_or(BadRequest::NotAGet)?;
    let mut parts = first_line.split(' ');
    let (Some("GET"), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(BadRequest::NotAGet);
    };
    if !version.starts_with("HTTP/1.") || !target.starts_with('/') {
        return Err(BadRequest::NotAGet);
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut parameters: HashMap<String, Vec<String>> = HashMap::new();
    for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
        parameters
            .entry(name.into_owned())
            .or_default()
            .push(value.into_owned());
    }
    Ok(RequestLine {
        path: path.to_string(),
        query: query.to_string(),
        parameters,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn parse(raw: &[u8]) -> Result<RequestLine, BadRequest> {
        let mut reader = raw;
        read_request_line(&mut reader).await
    }

    #[tokio::test]
    async fn a_get_yields_its_path_and_parameters() {
        let line =
            parse(b"GET /?code=4%2F0Ab&state=xyz&state=abc HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                .await
                .unwrap();
        assert_eq!(line.path, "/");
        assert_eq!(line.single("code"), Some("4/0Ab"));
        assert_eq!(
            line.single("state"),
            None,
            "a parameter sent twice is not single"
        );
        assert_eq!(line.query, "code=4%2F0Ab&state=xyz&state=abc");
    }

    #[tokio::test]
    async fn other_requests_are_refused() {
        assert_eq!(
            parse(b"POST / HTTP/1.1\r\n\r\n").await.unwrap_err(),
            BadRequest::NotAGet
        );
        assert_eq!(
            parse(b"GET / HTTP/1.1\r\n").await.unwrap_err(),
            BadRequest::Incomplete
        );
        let mut huge = b"GET /?a=".to_vec();
        huge.extend(std::iter::repeat_n(b'a', 10_000));
        assert_eq!(parse(&huge).await.unwrap_err(), BadRequest::TooLarge);
    }
}
