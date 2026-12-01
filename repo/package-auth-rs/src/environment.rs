//! Which MooNitoring the client talks to: production unless stage is chosen on purpose.

use url::Url;

use crate::Error;

/// The issuer of production.
const PRODUCTION_ISSUER: &str = "https://access.moonitoring.com";

/// The issuer of stage, MooNitoring's test environment. Its hosts admit only MooNitoring's testers.
const STAGE_ISSUER: &str = "https://stage-access.moonitoring.com";

/// A MooNitoring environment. **Production is the default**: stage is used only when it is named, so that an
/// application never reaches it by mistake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Environment {
    /// `https://access.moonitoring.com`.
    #[default]
    Production,
    /// `https://stage-access.moonitoring.com`, for MooNitoring's testers only.
    Stage,
}

impl Environment {
    /// The issuer of this environment.
    pub fn issuer(self) -> Issuer {
        let url = match self {
            Self::Production => PRODUCTION_ISSUER,
            Self::Stage => STAGE_ISSUER,
        };
        Issuer::custom(url).expect("the built-in issuers are valid")
    }
}

/// The identifier of an authorization server, compared exactly with the `iss` of its metadata, of its callbacks
/// (RFC 9207) and of its ID tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issuer {
    /// The identifier exactly as written: the comparison with `iss` is a comparison of strings.
    id: String,
    url: Url,
}

impl Issuer {
    /// Production's issuer, the default.
    pub fn production() -> Self {
        Environment::Production.issuer()
    }

    /// Stage's issuer.
    pub fn stage() -> Self {
        Environment::Stage.issuer()
    }

    /// Any other issuer, such as one of your own tests. It must be `https`, or `http` on a loopback address
    /// (`127.0.0.1`, `[::1]` or `localhost`) for a server on your own computer, with no query and no fragment.
    pub fn custom(issuer: &str) -> Result<Self, Error> {
        let url = Url::parse(issuer)
            .map_err(|_| Error::Configuration("the issuer is not an absolute URL".into()))?;
        if url.query().is_some() || url.fragment().is_some() {
            return Err(Error::Configuration(
                "the issuer has a query or a fragment".into(),
            ));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(Error::Configuration(
                "the issuer carries credentials".into(),
            ));
        }
        match url.scheme() {
            "https" => {}
            "http" if is_loopback(&url) => {}
            _ => {
                return Err(Error::Configuration(
                    "the issuer must use https (or http on a loopback address)".into(),
                ));
            }
        }
        Ok(Self {
            id: issuer.to_string(),
            url,
        })
    }

    /// The identifier, as `iss` carries it.
    pub fn as_str(&self) -> &str {
        &self.id
    }

    /// The identifier as a URL.
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Whether the issuer runs on this computer, where plain `http` endpoints are accepted.
    pub(crate) fn is_loopback(&self) -> bool {
        is_loopback(&self.url)
    }
}

/// Whether `url` names this computer.
pub(crate) fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_is_the_default() {
        assert_eq!(Environment::default(), Environment::Production);
        assert_eq!(
            Environment::default().issuer().as_str(),
            "https://access.moonitoring.com"
        );
        assert_eq!(
            Issuer::stage().as_str(),
            "https://stage-access.moonitoring.com"
        );
    }

    #[test]
    fn a_custom_issuer_must_be_https_or_loopback() {
        assert!(Issuer::custom("https://id.example").is_ok());
        assert!(Issuer::custom("http://127.0.0.1:8100").is_ok());
        assert!(Issuer::custom("http://localhost:8100").is_ok());
        assert!(Issuer::custom("http://id.example").is_err());
        assert!(Issuer::custom("https://id.example/?a=b").is_err());
        assert!(Issuer::custom("https://user:pw@id.example").is_err());
        assert!(Issuer::custom("not a url").is_err());
        assert_eq!(
            Issuer::custom("https://id.example/").unwrap().as_str(),
            "https://id.example/",
            "kept as written: iss is compared as a string"
        );
    }
}
