use std::net::IpAddr;

use laravel::cookie::{Cookie, SameSite};
use laravel::http::{Middleware, Next, Request, Response};
use laravel::time::ToSpan;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::Error;

const COOKIE: &str = "suspicious_login_device";

/// Browser and client context. IP addresses come from the framework's trusted proxy handling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginContext {
    /// Framework-resolved client address, respecting the application's trusted proxies.
    pub ip: IpAddr,
    /// Bounded, untrusted browser description; never interpreted as HTML.
    pub user_agent: Option<String>,
    /// SHA-256 of a random encrypted browser cookie, not the user agent or a hardware identity.
    pub device_fingerprint: String,
}

#[derive(Debug, Clone)]
struct Device(String);

impl LoginContext {
    /// Resolve the IP and selected device fingerprint without geolocation lookups.
    ///
    /// # Errors
    /// Propagates fingerprint errors, including missing cookie middleware.
    pub fn from_request(
        request: &Request,
        fingerprinter: &impl Fingerprinter,
    ) -> laravel::Result<Self> {
        Ok(Self {
            ip: request.ip(),
            user_agent: request
                .header("user-agent")
                .map(|agent| agent.chars().take(1024).collect()),
            device_fingerprint: fingerprinter.fingerprint(request)?,
        })
    }
}

/// Request fingerprint strategy. Select the type in `service_provider_with`.
pub trait Fingerprinter: Clone + Send + Sync + 'static {
    /// Return a familiarity signal, not an authentication credential.
    ///
    /// # Errors
    /// Return an error when required request context is missing or cannot be read.
    fn fingerprint(&self, request: &Request) -> laravel::Result<String>;
}

/// Default encrypted random browser-cookie identity, stable across browser updates.
#[derive(Debug, Clone, Copy, Default)]
pub struct CookieFingerprinter;

impl Fingerprinter for CookieFingerprinter {
    fn fingerprint(&self, request: &Request) -> laravel::Result<String> {
        Ok(request
            .extension::<Device>()
            .ok_or(Error::MissingDeviceMiddleware)?
            .0
            .clone())
    }
}

/// Stateless alternative: removes dotted numeric versions before hashing the user agent.
/// Different browsers with the same user agent are indistinguishable with this strategy.
#[derive(Debug, Clone, Copy, Default)]
pub struct UserAgentFingerprinter;

impl Fingerprinter for UserAgentFingerprinter {
    fn fingerprint(&self, request: &Request) -> laravel::Result<String> {
        let versions = regex::Regex::new(r"\d+([._]\d+)+")?;
        let agent = versions.replace_all(request.header("user-agent").unwrap_or_default(), "");
        Ok(format!("{:x}", Sha256::digest(agent.as_bytes())))
    }
}

/// Add to the `web` group after `EncryptCookies`. Never exempt this cookie from encryption.
///
/// A new random identifier is generated for missing or invalid cookies. This is a familiarity
/// signal, not an authentication credential. Clearing or stealing a cookie changes its meaning.
#[derive(Debug, Clone, Copy)]
pub struct DeviceCookie;

impl Middleware for DeviceCookie {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        // Check the application key before accepting or issuing a browser identifier.
        request.encrypter()?;
        let id = request
            .cookie(COOKIE)
            .and_then(|value| Uuid::parse_str(&value).ok())
            .filter(|id| id.get_version_num() == 4)
            .unwrap_or_else(Uuid::new_v4);
        let value = id.to_string();
        let fingerprint = format!("{:x}", Sha256::digest(value.as_bytes()));
        let secure = request.is_secure();
        request.extensions_mut().insert(Device(fingerprint));
        let response = next.run(request).await;
        let mut cookie = Cookie::new(COOKIE, value)
            .max_age(365.days())
            .http_only(true)
            .same_site(SameSite::Lax);
        if secure {
            cookie = cookie.secure(true);
        }
        Ok(response.with_cookie(cookie))
    }
}
