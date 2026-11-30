use std::time::Duration;

use laravel::config::Env;

use crate::LoginAttempt;
use crate::drivers::{Geolocation, ReputationDriver};
use crate::policy::Policy;

/// Native typed config section; override in the application's `with_config` callback.
#[derive(Debug, Clone)]
pub struct Config {
    /// Enable observations from login helpers. Explicit recording remains available.
    pub enabled: bool,
    /// Default checks and actions.
    pub policy: Policy,
    /// Select a policy after properties are resolved. Not called for failures.
    pub policy_resolver: Option<fn(&LoginAttempt) -> Policy>,
    /// Resolve metadata before policy selection. Explicit properties take precedence.
    pub properties:
        fn(&laravel::http::Request, Option<&str>) -> serde_json::Map<String, serde_json::Value>,
    /// IP geolocation driver and its cache settings.
    pub geolocation: Geolocation,
    /// IP reputation driver and its cache settings.
    pub reputation: ReputationDriver,
    /// Framework mailer, or application default.
    pub mailer: Option<String>,
    /// Framework queue connection, or mail default.
    pub queue_connection: Option<String>,
    /// Framework queue name, or mail default.
    pub queue: Option<String>,
    /// History retention; inclusive cutoff.
    pub retention: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: true,
            policy: Policy::default(),
            policy_resolver: None,
            properties: |_, _| Default::default(),
            geolocation: Geolocation::default(),
            reputation: ReputationDriver::default(),
            mailer: None,
            queue_connection: None,
            queue: None,
            retention: Duration::from_secs(365 * 86_400),
        }
    }
}

impl Config {
    /// Read defaults through the framework's validated environment reader.
    pub fn from_env(env: &Env) -> Self {
        Self {
            enabled: env.get("SUSPICIOUS_LOGIN_ENABLED").unwrap_or(true),
            policy: Policy {
                medium_threshold: env.get("SUSPICIOUS_LOGIN_MEDIUM_THRESHOLD").unwrap_or(40),
                high_threshold: env.get("SUSPICIOUS_LOGIN_HIGH_THRESHOLD").unwrap_or(70),
                ..Policy::default()
            },
            retention: Duration::from_secs(
                env.get::<u64>("SUSPICIOUS_LOGIN_RETENTION_DAYS")
                    .unwrap_or(365)
                    .saturating_mul(86_400),
            ),
            mailer: env.get("SUSPICIOUS_LOGIN_MAILER"),
            queue_connection: env.get("SUSPICIOUS_LOGIN_QUEUE_CONNECTION"),
            queue: env.get("SUSPICIOUS_LOGIN_QUEUE"),
            geolocation: Geolocation::from_env(env),
            reputation: ReputationDriver::from_env(env),
            ..Self::default()
        }
    }

    /// Validate settings at application startup, before authentication is used.
    pub fn validate(&self) -> Result<(), Error> {
        self.policy.validate()?;
        if self.retention.as_secs() == 0 || self.retention.as_secs() > i64::MAX as u64 {
            return Err(Error::InvalidRetention);
        }
        self.geolocation.validate()?;
        self.reputation.validate()?;
        Ok(())
    }
}

/// Configuration and integration failures; IO and framework errors retain their types.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Thresholds must be ordered. Zero is supported, matching PHP.
    #[error("risk thresholds must satisfy medium < high")]
    InvalidThresholds,
    /// Retention must fit the stored second range.
    #[error("retention must be between one second and i64::MAX seconds")]
    InvalidRetention,
    /// Missing browser-cookie middleware on a monitored route.
    #[error("add DeviceCookie inside the web middleware group, or select UserAgentFingerprinter")]
    MissingDeviceMiddleware,
    /// Invalid driver setup.
    #[error("{0}")]
    InvalidDriver(String),
}
