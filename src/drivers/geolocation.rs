use std::{
    collections::HashMap,
    fmt,
    future::Future,
    net::IpAddr,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, LazyLock, Mutex},
    time::SystemTime,
};

use laravel::{
    cache,
    config::Env,
    http::{Request, client},
    time::ToSpan,
};
use serde::{Deserialize, Serialize};

use super::{optional_response, public_ip};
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
    #[must_use]
    pub fn distance_km(&self, other: &Self) -> Option<f64> {
        let latitude = self.latitude?.to_radians();
        let longitude = self.longitude?.to_radians();
        let other_latitude = other.latitude?.to_radians();
        let other_longitude = other.longitude?.to_radians();
        let haversine = ((other_latitude - latitude) / 2.0).sin().powi(2)
            + latitude.cos()
                * other_latitude.cos()
                * ((other_longitude - longitude) / 2.0).sin().powi(2);
        Some(6371.0 * 2.0 * haversine.clamp(0.0, 1.0).sqrt().asin())
    }
}

/// Application-defined geolocation backend. Native HTTP fakes remain available inside it.
pub trait Locator: fmt::Debug + Send + Sync + 'static {
    /// Look up one public IP. Return `None` for unknown locations.
    ///
    /// # Errors
    /// Return a framework error when the lookup cannot be completed.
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
    /// Application-owned driver shared across cloned configurations.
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

/// Geolocation settings. Public IPs go to ipinfo by default.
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
    #[must_use]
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

    /// Check driver setup before serving requests.
    ///
    /// # Errors
    /// Returns an unknown-driver or `MaxMind` database error for invalid settings.
    pub fn validate(&self) -> Result<(), Error> {
        match &self.driver {
            LocationDriver::Unknown(name) => {
                return Err(Error::UnknownLocationDriver(name.clone()));
            }
            LocationDriver::MaxMind(path) => {
                maxmind_reader(path).map_err(|source| Error::MaxMindDatabase {
                    path: path.clone(),
                    source,
                })?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Resolve a public IP; private/reserved addresses never reach external drivers.
    ///
    /// # Errors
    /// Propagates cache, database, custom-backend and malformed-response errors.
    pub async fn locate(
        &self,
        ip: IpAddr,
        request: Option<&Request>,
    ) -> laravel::Result<Option<Location>> {
        if !public_ip(ip) || matches!(self.driver, LocationDriver::Null) {
            return Ok(None);
        }
        // Proxy headers are request-specific: never reuse a claimed location for another request.
        if matches!(self.driver, LocationDriver::Cloudflare) {
            return Ok(request.and_then(cloudflare_location));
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
            LocationDriver::Cloudflare => Ok(request.and_then(cloudflare_location)),
            LocationDriver::Ipinfo(token) => ipinfo_location(ip, token.as_deref()).await,
            LocationDriver::MaxMind(path) => {
                let path = path.clone();
                let reader = laravel::task::spawn_blocking(move || maxmind_reader(&path)).await??;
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
            LocationDriver::Unknown(name) => Err(Error::UnknownLocationDriver(name.clone()).into()),
        }
    }
}

struct MaxMindDatabase {
    reader: Arc<maxminddb::Reader<Vec<u8>>>,
    modified: SystemTime,
    len: u64,
}

fn maxmind_reader(
    path: &Path,
) -> Result<Arc<maxminddb::Reader<Vec<u8>>>, maxminddb::MaxMindDbError> {
    // Keep public configuration structs unchanged while sharing readers across clones and instances.
    static READERS: LazyLock<Mutex<HashMap<PathBuf, MaxMindDatabase>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    let mut readers = READERS
        .lock()
        .map_err(|_| std::io::Error::other("MaxMind reader cache lock poisoned"))?;
    let metadata = std::fs::metadata(path)?;
    let modified = metadata.modified()?;
    if let Some(database) = readers.get(path)
        && database.modified == modified
        && database.len == metadata.len()
    {
        return Ok(Arc::clone(&database.reader));
    }

    let reader = Arc::new(maxminddb::Reader::open_readfile(path)?);
    readers.insert(
        path.to_owned(),
        MaxMindDatabase {
            reader: Arc::clone(&reader),
            modified,
            len: metadata.len(),
        },
    );
    Ok(reader)
}

fn cloudflare_location(request: &Request) -> Option<Location> {
    let country = request.header("CF-IPCountry")?.to_uppercase();
    if country == "XX" {
        return None;
    }
    Some(Location {
        country,
        city: request.header("CF-IPCity").map(str::to_owned),
        latitude: request.header("CF-IPLatitude").and_then(|v| v.parse().ok()),
        longitude: request
            .header("CF-IPLongitude")
            .and_then(|v| v.parse().ok()),
    })
}

async fn ipinfo_location(ip: IpAddr, token: Option<&str>) -> laravel::Result<Option<Location>> {
    let mut pending = client::get(format!("https://ipinfo.io/{ip}/json")).timeout(2.seconds());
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
