use std::{fmt, future::Future, net::IpAddr, pin::Pin, sync::Arc};

use laravel::{cache, config::Env, http::client, time::ToSpan};
use serde::{Deserialize, Serialize};

use super::{optional_response, public_ip};
use crate::Error;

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
    ///
    /// # Errors
    /// Return a framework error when the lookup cannot be completed.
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
    /// `AbuseIPDB` API key.
    AbuseIpDb(String),
    /// Application backend shared across cloned configurations.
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
    ///
    /// # Errors
    /// Returns a missing-key or unknown-source error for invalid settings.
    pub fn validate(&self) -> Result<(), Error> {
        match &self.source {
            ReputationSource::AbuseIpDb(key) if key.is_empty() => Err(Error::MissingAbuseIpDbKey),
            ReputationSource::Unknown(name) => Err(Error::UnknownReputationSource(name.clone())),
            _ => Ok(()),
        }
    }

    /// Cached public-IP reputation. Outages return unknown evidence, not an abusive verdict.
    ///
    /// # Errors
    /// Propagates cache, custom-backend and malformed-response errors.
    pub async fn check(&self, ip: IpAddr) -> laravel::Result<Reputation> {
        if !public_ip(ip) || matches!(self.source, ReputationSource::Null) {
            return Ok(Reputation::default());
        }
        cache::remember(
            &format!("suspicious-login:reputation:{ip}"),
            i64::from(self.cache_ttl).seconds(),
            || self.lookup(ip),
        )
        .await
    }

    async fn lookup(&self, ip: IpAddr) -> laravel::Result<Reputation> {
        match &self.source {
            ReputationSource::Null => Ok(Reputation::default()),
            ReputationSource::Tor(url) => {
                let list: Vec<IpAddr> =
                    cache::remember("suspicious-login:tor-exits", 1.hours(), || async {
                        let response =
                            optional_response(client::get(url).timeout(5.seconds())).await?;
                        Ok(response.map_or_default(|r| {
                            r.text()
                                .lines()
                                .filter_map(|line| line.trim().parse().ok())
                                .collect()
                        }))
                    })
                    .await?;
                Ok(Reputation {
                    tor: list.contains(&ip),
                    abuse_score: None,
                })
            }
            ReputationSource::AbuseIpDb(key) => abuseipdb_reputation(ip, key).await,
            ReputationSource::Custom(driver) => driver.check(ip).await,
            ReputationSource::Unknown(name) => {
                Err(Error::UnknownReputationSource(name.clone()).into())
            }
        }
    }
}

async fn abuseipdb_reputation(ip: IpAddr, key: &str) -> laravel::Result<Reputation> {
    let response = optional_response(
        client::get("https://api.abuseipdb.com/api/v2/check")
            .timeout(2.seconds())
            .header("Key", key)
            .accept_json()
            .query([("ipAddress", ip.to_string()), ("maxAgeInDays", "90".into())]),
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
