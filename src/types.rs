use std::any::type_name;

use laravel::auth::Authenticatable;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::{LoginContext, drivers::Location};

/// An authenticated account with an application-approved warning destination.
pub trait LoginUser: Authenticatable {
    /// Return `None` to skip warning email for this account.
    fn suspicious_login_email(&self) -> Option<&str>;
}

/// Severity, not proof that an account is compromised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RiskLevel {
    /// Below the medium threshold.
    Low,
    /// At or above the medium threshold.
    Medium,
    /// At or above the high threshold.
    High,
}

/// One check's contribution to a risk score.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reason {
    /// Stable check name, including custom checks.
    pub check: String,
    /// Points contributed before the total is capped at 100.
    pub score: u32,
    /// Human-readable explanation.
    pub reason: String,
}

/// A successful or rejected login; passwords are never accepted in this record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoginAttempt {
    /// Unique attempt key.
    pub id: String,
    /// Rust account type, separating independent account providers.
    pub user_type: String,
    /// JSON-encoded account key, when known.
    pub user_id: Option<String>,
    /// Login identifier used by rejected credentials and credential-stuffing checks.
    pub identifier: Option<String>,
    /// Application guard label.
    pub guard: Option<String>,
    /// Whether credentials or an explicit login succeeded.
    pub successful: bool,
    /// Whether a policy blocked this login.
    pub blocked: bool,
    /// Request fingerprint and framework-resolved IP.
    pub context: LoginContext,
    /// Optional IP geolocation.
    pub location: Option<Location>,
    /// Score capped at 100; absent on failures and the none preset.
    pub risk_score: Option<u32>,
    /// Selected risk level.
    pub risk_level: Option<RiskLevel>,
    /// Flagged checks in policy order.
    pub reasons: Vec<Reason>,
    /// Application properties, resolved before policy selection and checks.
    pub properties: Map<String, Value>,
    /// Unix seconds at observation time.
    pub created_at: i64,
}

impl LoginAttempt {
    /// Construct an unassessed record for explicit recording or standalone assessment.
    ///
    /// # Errors
    /// Returns an error if the account key cannot be serialized.
    pub fn new<U: Authenticatable>(
        user: Option<&U>,
        successful: bool,
        context: LoginContext,
    ) -> laravel::Result<Self> {
        Ok(Self {
            id: Uuid::new_v4().to_string(),
            user_type: type_name::<U>().into(),
            user_id: user
                .map(|user| serde_json::to_string(&user.auth_id()))
                .transpose()?,
            identifier: None,
            guard: None,
            successful,
            blocked: false,
            context,
            location: None,
            risk_score: None,
            risk_level: None,
            reasons: Vec::new(),
            properties: Map::new(),
            created_at: laravel::now().timestamp().as_second(),
        })
    }

    /// Whether a suspicious-detected event and risk actions should run.
    #[must_use]
    pub fn is_suspicious(&self) -> bool {
        matches!(self.risk_level, Some(RiskLevel::Medium | RiskLevel::High))
    }

    /// Read a nested application property using dot-separated object keys.
    #[must_use]
    pub fn property(&self, path: &str) -> Option<&Value> {
        let mut keys = path.split('.');
        let mut value = self.properties.get(keys.next()?)?;
        for key in keys {
            value = value.get(key)?;
        }
        Some(value)
    }
}

/// Extra metadata for an explicit observation. Explicit properties override the resolver.
#[derive(Debug, Clone, Default)]
pub struct LoginOptions {
    /// Application guard label.
    pub guard: Option<String>,
    /// Non-secret login identifier.
    pub identifier: Option<String>,
    /// Application-defined metadata. Never include passwords or access tokens.
    pub properties: Map<String, Value>,
}

/// Dispatched after persistence, before risk actions.
#[derive(Debug, Clone)]
pub struct LoginAttemptRecorded(pub LoginAttempt);
/// Dispatched for medium/high risk, before risk actions.
#[derive(Debug, Clone)]
pub struct SuspiciousLoginDetected(pub LoginAttempt);
/// Dispatched after blocked status is saved and before logout/response.
#[derive(Debug, Clone)]
pub struct SuspiciousLoginBlocked(pub LoginAttempt);
