//! The sign-in of a web app's server (feature `web`): the pending sign-in and the session kept in sealed, HttpOnly
//! cookies, and the page to return to restricted to this site. The page never sees a token.

mod return_to;
mod sealer;
mod session;

pub use return_to::safe_return_to;
pub use sealer::CookieSealer;
pub use session::WebSession;
