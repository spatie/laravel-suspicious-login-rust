//! Presets and ordered actions. Extend the default lists or select a policy per attempt.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::{
    Error, LoginAttempt, RiskLevel,
    checks::{Check, Rule},
};

/// An application action can use native services, events, notifications, and queues.
pub trait LoginAction: Send + Sync + fmt::Debug + 'static {
    /// Execute once, in policy order. Failures stop subsequent actions.
    ///
    /// # Errors
    /// Return the native service error when the action cannot be completed.
    fn execute<'a>(
        &'a self,
        attempt: &'a LoginAttempt,
    ) -> Pin<Box<dyn Future<Output = laravel::Result<()>> + Send + 'a>>;
}

/// Ordered response to a suspicious login. Put blocking last, after notifications.
#[derive(Debug, Clone)]
pub enum Action {
    /// Queue the selected native mailable.
    Notify,
    /// Persist blocked status and emit the blocked event. Helpers then log out and respond.
    Block,
    /// Application-defined native integration.
    Custom(Arc<dyn LoginAction>),
}

/// Checks, risk thresholds and actions selected before assessment and retained through save.
#[derive(Debug, Clone)]
pub struct Policy {
    /// Disable assessment and lookups, but retain explicit recording and recorded events.
    pub assess: bool,
    /// Checks in evaluation/reason order.
    pub checks: Vec<Arc<dyn Check>>,
    /// Inclusive medium threshold; zero is valid.
    pub medium_threshold: u32,
    /// Inclusive high threshold; high does not also run medium actions.
    pub high_threshold: u32,
    /// Medium-risk actions.
    pub on_medium: Vec<Action>,
    /// High-risk actions.
    pub on_high: Vec<Action>,
    /// Error response after logout. Replacing it cannot bypass persistence or logout.
    pub blocked_response: fn(&LoginAttempt) -> laravel::Error,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            assess: true,
            checks: vec![
                Rule::NewDevice(25).shared(),
                Rule::NewIp(10).shared(),
                Rule::NewCountry(30).shared(),
                Rule::ImpossibleTravel {
                    score: 60,
                    max_speed_kmh: 900.0,
                    min_distance_km: 300.0,
                }
                .shared(),
                Rule::FailedAttempts {
                    score: 30,
                    threshold: 5,
                    minutes: 15,
                }
                .shared(),
                Rule::CredentialStuffing {
                    score: 40,
                    threshold: 5,
                    minutes: 60,
                }
                .shared(),
                Rule::SuspiciousUserAgent(20).shared(),
            ],
            medium_threshold: 40,
            high_threshold: 70,
            on_medium: vec![Action::Notify],
            on_high: vec![Action::Notify],
            blocked_response: |_| {
                laravel::validation::InvalidInput::new().with("email", "We blocked this login because it looked suspicious. Please contact support if this was you.").into()
            },
        }
    }
}

impl Policy {
    /// Default detection, without notifications or blocking.
    #[must_use]
    pub fn monitor_only() -> Self {
        Self {
            on_medium: vec![],
            on_high: vec![],
            ..Self::default()
        }
    }
    /// Record only, with no assessment, lookups or risk actions.
    #[must_use]
    pub fn none() -> Self {
        Self {
            assess: false,
            checks: vec![],
            ..Self::monitor_only()
        }
    }
    /// Classify with inclusive thresholds.
    #[must_use]
    pub fn risk_level(&self, score: u32) -> RiskLevel {
        if score >= self.high_threshold {
            RiskLevel::High
        } else if score >= self.medium_threshold {
            RiskLevel::Medium
        } else {
            RiskLevel::Low
        }
    }
    /// Validate thresholds independently for dynamically selected policies too.
    ///
    /// # Errors
    /// Returns [`Error::InvalidThresholds`] unless medium is below high.
    pub fn validate(&self) -> Result<(), Error> {
        if self.medium_threshold >= self.high_threshold {
            return Err(Error::InvalidThresholds);
        }
        Ok(())
    }
    /// Only actions for the selected level, in their configured order.
    #[must_use]
    pub fn actions(&self, level: RiskLevel) -> &[Action] {
        match level {
            RiskLevel::Low => &[],
            RiskLevel::Medium => &self.on_medium,
            RiskLevel::High => &self.on_high,
        }
    }
}
