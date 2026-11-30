//! Geolocation and IP reputation through native HTTP and cache services.

use std::{fmt, future::Future, net::IpAddr, path::PathBuf, pin::Pin, sync::Arc};

use laravel::{
    cache,
    config::Env,
    http::{Request, client},
    time::ToSpan,
};
use serde::{Deserialize, Serialize};

use crate::Error;

/// Approximate IP location, never a verified account location.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Location {
    /// ISO country code.
    pub country: String,
    /// Optional city.
    pub city: Option<String>,
    /// Optional latitude in degrees.
    pub latitude: Option<f64>,
    /// Optional longitude in degrees.
    pub longitude: Option<f64>,
}

impl Location {
    /// Great-circle distance; absent when either location lacks coordinates.
    pub fn distance_km(&self, other: &Self) -> Option<f64> {
        let (a, b, c, d) = (
            self.latitude?.to_radians(),
            self.longitude?.to_radians(),
            other.latitude?.to_radians(),
            other.longitude?.to_radians(),
        );
        let haversine =
            ((c - a) / 2.0).sin().powi(2) + a.cos() * c.cos() * ((d - b) / 2.0).sin().powi(2);
        Some(6371.0 * 2.0 * haversine.clamp(0.0, 1.0).sqrt().asin())
    }
}

/// Application-defined geolocation backend. Native HTTP fakes remain available inside it.
pub trait Locator: fmt::Debug + Send + Sync + 'static {
    /// Look up one public IP. Return `None` for unknown locations.
    fn locate<'a>(
        &'a self,
        ip: IpAddr,
        request: Option<&'a Request>,
    ) -> Pin<Box<dyn Future<Output = laravel::Result<Option<Location>>> + Send + 'a>>;
}

/// Geolocation backend selection.
#[derive(Clone)]
pub enum LocationDriver {
    /// No lookups.
    Null,
    /// ipinfo.io with an optional bearer token.
    Ipinfo(Option<String>),
    /// Headers added by a trusted Cloudflare proxy. Enable only behind that proxy.
    Cloudflare,
    /// Local GeoLite2/GeoIP2 City database path.
    MaxMind(PathBuf),
    /// Application-owned driver.
    Custom(Arc<dyn Locator>),
    /// Invalid environment selection, rejected at startup.
    Unknown(String),
}

impl fmt::Debug for LocationDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("Null"),
            Self::Ipinfo(_) => f.write_str("Ipinfo { token: [REDACTED] }"),
            Self::Cloudflare => f.write_str("Cloudflare"),
            Self::MaxMind(path) => f.debug_tuple("MaxMind").field(path).finish(),
            Self::Custom(driver) => f.debug_tuple("Custom").field(driver).finish(),
            Self::Unknown(name) => f.debug_tuple("Unknown").field(name).finish(),
        }
    }
}

/// Geolocation settings. Public IPs go to ipinfo by default, matching PHP.
#[derive(Debug, Clone)]
pub struct Geolocation {
    /// Selected backend.
    pub driver: LocationDriver,
    /// Native cache lifetime in seconds.
    pub cache_ttl: u32,
}

impl Default for Geolocation {
    fn default() -> Self {
        Self {
            driver: LocationDriver::Ipinfo(None),
            cache_ttl: 604_800,
        }
    }
}

impl Geolocation {
    /// Disable all external location requests.
    pub fn disabled() -> Self {
        Self {
            driver: LocationDriver::Null,
            ..Self::default()
        }
    }
    /// Read driver, credentials and TTL from native environment config.
    pub fn from_env(env: &Env) -> Self {
        Self {
            driver: match env
                .get::<String>("SUSPICIOUS_LOGIN_GEOLOCATION")
                .as_deref()
                .unwrap_or("ipinfo")
            {
                "null" => LocationDriver::Null,
                "ipinfo" => LocationDriver::Ipinfo(env.get("IPINFO_TOKEN")),
                "cloudflare" => LocationDriver::Cloudflare,
                "maxmind" => LocationDriver::MaxMind(
                    env.get::<String>("MAXMIND_DATABASE_PATH")
                        .unwrap_or_else(|| "storage/app/geoip/GeoLite2-City.mmdb".into())
                        .into(),
                ),
                name => LocationDriver::Unknown(name.into()),
            },
            cache_ttl: env
                .get("SUSPICIOUS_LOGIN_LOCATION_CACHE_TTL")
                .unwrap_or(604_800),
        }
    }
    /// Check invalid selections and unreadable MaxMind databases before serving requests.
    pub fn validate(&self) -> Result<(), Error> {
        match &self.driver {
            LocationDriver::Unknown(name) => {
                return Err(Error::InvalidDriver(format!(
                    "unknown geolocation driver: {name}"
                )));
            }
            LocationDriver::MaxMind(path) => {
                maxminddb::Reader::open_readfile(path).map_err(|error| {
                    Error::InvalidDriver(format!("MaxMind database {}: {error}", path.display()))
                })?;
            }
            _ => {}
        }
        Ok(())
    }
    /// Resolve a public IP; private/reserved addresses never reach external drivers.
    pub async fn locate(
        &self,
        ip: IpAddr,
        request: Option<&Request>,
    ) -> laravel::Result<Option<Location>> {
        if !public_ip(ip) {
            return Ok(None);
        }
        // Proxy headers are request-specific: never reuse a claimed location for another request.
        if matches!(self.driver, LocationDriver::Cloudflare) {
            return self.lookup(ip, request).await;
        }
        cache::remember(
            &format!("suspicious-login:location:{ip}"),
            i64::from(self.cache_ttl).seconds(),
            || self.lookup(ip, request),
        )
        .await
    }
    async fn lookup(
        &self,
        ip: IpAddr,
        request: Option<&Request>,
    ) -> laravel::Result<Option<Location>> {
        match &self.driver {
            LocationDriver::Null => Ok(None),
            LocationDriver::Cloudflare => Ok(request.and_then(|r| {
                let country = r.header("CF-IPCountry")?.to_uppercase();
                if country == "XX" {
                    return None;
                }
                Some(Location {
                    country,
                    city: r.header("CF-IPCity").map(str::to_owned),
                    latitude: r.header("CF-IPLatitude").and_then(|v| v.parse().ok()),
                    longitude: r.header("CF-IPLongitude").and_then(|v| v.parse().ok()),
                })
            })),
            LocationDriver::Ipinfo(token) => {
                let mut pending =
                    client::get(format!("https://ipinfo.io/{ip}/json")).timeout(2.seconds());
                if let Some(token) = token {
                    pending = pending.token(token);
                }
                let Some(response) = optional_response(pending).await? else {
                    return Ok(None);
                };
                let data: serde_json::Value = response.json()?;
                let Some(country) = data["country"].as_str() else {
                    return Ok(None);
                };
                let mut coordinates = data["loc"].as_str().unwrap_or_default().split(',');
                Ok(Some(Location {
                    country: country.to_uppercase(),
                    city: data["city"].as_str().map(str::to_owned),
                    latitude: coordinates.next().and_then(|v| v.parse().ok()),
                    longitude: coordinates.next().and_then(|v| v.parse().ok()),
                }))
            }
            LocationDriver::MaxMind(path) => {
                let reader = maxminddb::Reader::open_readfile(path)?;
                let Some(city) = reader.lookup(ip)?.decode::<maxminddb::geoip2::City>()? else {
                    return Ok(None);
                };
                Ok(city.country.iso_code.map(|country| Location {
                    country: country.into(),
                    city: city.city.names.english.map(str::to_owned),
                    latitude: city.location.latitude,
                    longitude: city.location.longitude,
                }))
            }
            LocationDriver::Custom(driver) => driver.locate(ip, request).await,
            LocationDriver::Unknown(name) => {
                Err(Error::InvalidDriver(format!("unknown geolocation driver: {name}")).into())
            }
        }
    }
}

/// Reputation evidence returned by a configured driver.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reputation {
    /// Whether the address is a Tor exit node.
    pub tor: bool,
    /// Abuse confidence, 0–100; unknown when absent.
    pub abuse_score: Option<u32>,
}

/// Application-defined IP reputation backend.
pub trait ReputationLookup: fmt::Debug + Send + Sync + 'static {
    /// Check a public IP.
    fn check(
        &self,
        ip: IpAddr,
    ) -> Pin<Box<dyn Future<Output = laravel::Result<Reputation>> + Send + '_>>;
}

/// Supported reputation sources; credentials are redacted from Debug.
#[derive(Clone)]
pub enum ReputationSource {
    /// No reputation lookup.
    Null,
    /// Download and cache a Tor exit list from this URL.
    Tor(String),
    /// AbuseIPDB API key.
    AbuseIpDb(String),
    /// Application backend.
    Custom(Arc<dyn ReputationLookup>),
    /// Invalid environment selection, rejected on startup.
    Unknown(String),
}

impl fmt::Debug for ReputationSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AbuseIpDb(_) => f.write_str("AbuseIpDb { key: [REDACTED] }"),
            Self::Tor(url) => f.debug_tuple("Tor").field(url).finish(),
            Self::Null => f.write_str("Null"),
            Self::Custom(driver) => f.debug_tuple("Custom").field(driver).finish(),
            Self::Unknown(name) => f.debug_tuple("Unknown").field(name).finish(),
        }
    }
}

/// Reputation driver and cache lifetime.
#[derive(Debug, Clone)]
pub struct ReputationDriver {
    /// Selected source.
    pub source: ReputationSource,
    /// Native cache lifetime in seconds.
    pub cache_ttl: u32,
}

impl Default for ReputationDriver {
    fn default() -> Self {
        Self {
            source: ReputationSource::Null,
            cache_ttl: 86_400,
        }
    }
}

impl ReputationDriver {
    /// Read reputation settings through native environment config.
    pub fn from_env(env: &Env) -> Self {
        Self {
            source: match env
                .get::<String>("SUSPICIOUS_LOGIN_IP_REPUTATION")
                .as_deref()
                .unwrap_or("null")
            {
                "null" => ReputationSource::Null,
                "tor" => ReputationSource::Tor(
                    env.get("SUSPICIOUS_LOGIN_TOR_URL")
                        .unwrap_or_else(|| "https://check.torproject.org/torbulkexitlist".into()),
                ),
                "abuseipdb" => {
                    ReputationSource::AbuseIpDb(env.get("ABUSEIPDB_KEY").unwrap_or_default())
                }
                name => ReputationSource::Unknown(name.into()),
            },
            cache_ttl: env
                .get("SUSPICIOUS_LOGIN_REPUTATION_CACHE_TTL")
                .unwrap_or(86_400),
        }
    }
    /// Reject missing API keys and unknown sources.
    pub fn validate(&self) -> Result<(), Error> {
        match &self.source {
            ReputationSource::AbuseIpDb(key) if key.is_empty() => Err(Error::InvalidDriver(
                "set ABUSEIPDB_KEY when selecting abuseipdb".into(),
            )),
            ReputationSource::Unknown(name) => Err(Error::InvalidDriver(format!(
                "unknown reputation driver: {name}"
            ))),
            _ => Ok(()),
        }
    }
    /// Cached public-IP reputation. Outages return unknown evidence, not an abusive verdict.
    pub async fn check(&self, ip: IpAddr) -> laravel::Result<Reputation> {
        if !public_ip(ip) {
            return Ok(Reputation::default());
        }
        cache::remember(
            &format!("suspicious-login:reputation:{ip}"),
            i64::from(self.cache_ttl).seconds(),
            || async {
                match &self.source {
                    ReputationSource::Null => Ok(Reputation::default()),
                    ReputationSource::Tor(url) => {
                        let list: Vec<IpAddr> =
                            cache::remember("suspicious-login:tor-exits", 1.hours(), || async {
                                let response =
                                    optional_response(client::get(url).timeout(5.seconds()))
                                        .await?;
                                Ok(response
                                    .map(|r| {
                                        r.text()
                                            .lines()
                                            .filter_map(|line| line.trim().parse().ok())
                                            .collect()
                                    })
                                    .unwrap_or_default())
                            })
                            .await?;
                        Ok(Reputation {
                            tor: list.contains(&ip),
                            abuse_score: None,
                        })
                    }
                    ReputationSource::AbuseIpDb(key) => {
                        let response = optional_response(
                            client::get("https://api.abuseipdb.com/api/v2/check")
                                .timeout(2.seconds())
                                .header("Key", key)
                                .accept_json()
                                .query([
                                    ("ipAddress", ip.to_string()),
                                    ("maxAgeInDays", "90".into()),
                                ]),
                        )
                        .await?;
                        let Some(response) = response else {
                            return Ok(Reputation::default());
                        };
                        let data: serde_json::Value = response.json()?;
                        Ok(Reputation {
                            tor: data["data"]["isTor"].as_bool().unwrap_or(false),
                            abuse_score: data["data"]["abuseConfidenceScore"]
                                .as_u64()
                                .and_then(|n| u32::try_from(n).ok()),
                        })
                    }
                    ReputationSource::Custom(driver) => driver.check(ip).await,
                    ReputationSource::Unknown(name) => Err(Error::InvalidDriver(format!(
                        "unknown reputation driver: {name}"
                    ))
                    .into()),
                }
            },
        )
        .await
    }
}

async fn optional_response(
    pending: client::PendingRequest,
) -> laravel::Result<Option<client::Response>> {
    match pending.await {
        Ok(response) => Ok(response.successful().then_some(response)),
        Err(client::Error::Connection(_)) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_documentation()
                || ip.is_multicast()
                || ip.is_broadcast()
                || a == 0
                || a >= 240
                || (a == 100 && (64..=127).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (18..=19).contains(&b)))
        }
        IpAddr::V6(ip) => {
            if let Some(v4) = ip.to_ipv4_mapped() {
                return public_ip(IpAddr::V4(v4));
            }
            let parts = ip.segments();
            // Conservatively exclude special-purpose protocols, benchmarks and 6to4.
            parts[0] & 0xe000 == 0x2000
                && !(parts[0] == 0x2001 && parts[1] == 0x0db8)
                && !(parts[0] == 0x3fff && parts[1] < 0x1000)
                && !(parts[0] == 0x2001 && parts[1] < 0x0200)
                && parts[0] != 0x2002
        }
    }
}
