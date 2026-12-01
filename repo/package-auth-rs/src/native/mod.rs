//! The sign-in of a native app (RFC 8252): the system browser, and a one-shot listener on `127.0.0.1` for its
//! answer. Feature `native`.

mod browser;
mod loopback;
mod request_line;
mod sign_in;

pub use browser::{Browser, SystemBrowser};
pub use loopback::LoopbackListener;
pub use sign_in::NativeSignIn;
