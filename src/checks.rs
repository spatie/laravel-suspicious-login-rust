//! Detection rules and the extension point for application checks.

mod client;
mod failures;
mod history;

use std::{fmt, future::Future, pin::Pin, sync::Arc};

use crate::{LoginAttempt, Reason, drivers::Reputation};

/// Evidence loaded through the selected model. Checks never persist or run actions.
#[derive(Debug)]
pub struct Evidence<'a> {
    /// User history; rules additionally exclude the current and future attempts.
    pub history: &'a [LoginAttempt],
    /// Recent failed attempts across accounts, for credential stuffing.
    pub failures: &'a [LoginAttempt],
    /// Reputation resolved only when a selected check needs it.
    pub reputation: &'a Reputation,
}

impl Evidence<'_> {
    fn trusted<'a>(&'a self, attempt: &'a LoginAttempt) -> impl Iterator<Item = &'a LoginAttempt> {
        self.history.iter().filter(move |prior| {
            prior.id != attempt.id
                && prior.user_type == attempt.user_type
                && prior.user_id == attempt.user_id
                && prior.created_at <= attempt.created_at
                && prior.successful
                && !prior.blocked
        })
    }
}

/// An application check. Use `Arc::new(MyCheck)` in a policy's check list.
pub trait Check: fmt::Debug + Send + Sync + 'static {
    /// Failure-history window in seconds, or `None` if this check needs no failures.
    fn failure_window(&self) -> Option<i64> {
        None
    }
    /// Whether assessment must resolve IP reputation.
    fn needs_reputation(&self) -> bool {
        false
    }
    /// Return a scored reason, or `None` to pass.
    ///
    /// # Errors
    /// Return a framework error if evaluation fails; no risk actions run after that error.
    fn evaluate<'a>(
        &'a self,
        attempt: &'a LoginAttempt,
        evidence: &'a Evidence<'a>,
    ) -> Pin<Box<dyn Future<Output = laravel::Result<Option<Reason>>> + Send + 'a>>;
}

/// Built-in rules with explicit scores and rule-specific options.
#[derive(Debug, Clone)]
pub enum Rule {
    /// A browser absent from successful, unblocked history; points.
    NewDevice(u32),
    /// An IP absent from successful, unblocked history; points.
    NewIp(u32),
    /// A new country, when earlier known countries exist; points.
    NewCountry(u32),
    /// Great-circle speed, ignoring short distances caused by IP location error.
    ImpossibleTravel {
        /// Points.
        score: u32,
        /// Maximum plausible travel speed.
        max_speed_kmh: f64,
        /// Distances below this are ignored.
        min_distance_km: f64,
    },
    /// Rejected credentials for this account or its explicit login identifier.
    FailedAttempts {
        /// Points.
        score: u32,
        /// Inclusive count threshold.
        threshold: usize,
        /// Inclusive lookback window.
        minutes: u32,
    },
    /// One IP rejecting credentials for many distinct identifiers.
    CredentialStuffing {
        /// Points.
        score: u32,
        /// Inclusive distinct-account threshold.
        threshold: usize,
        /// Inclusive lookback window.
        minutes: u32,
    },
    /// Missing or automated user agent; points.
    SuspiciousUserAgent(u32),
    /// Allow/block lists, compared without case sensitivity; block takes precedence.
    Country {
        /// Points.
        score: u32,
        /// Empty means unrestricted.
        allowed: Vec<String>,
        /// Explicit denials.
        blocked: Vec<String>,
    },
    /// Another country in recent successful, unblocked history.
    MultipleCountries {
        /// Points.
        score: u32,
        /// Inclusive lookback window.
        minutes: u32,
    },
    /// Unfamiliar local hour, comparing at most the last 100 successful unblocked logins.
    UnusualTime {
        /// Points.
        score: u32,
        /// Minimum history size before judging time.
        minimum_logins: usize,
        /// Inclusive circular hour tolerance around midnight.
        tolerance_hours: u8,
        /// IANA timezone name; use the application's timezone when constructing the rule.
        timezone: String,
    },
    /// Tor/abuse evidence from the configured reputation source.
    IpReputation {
        /// Points.
        score: u32,
        /// Flag Tor unless explicitly allowed.
        flag_tor: bool,
        /// Inclusive abuse-confidence threshold.
        minimum_abuse_score: u32,
    },
}

impl Rule {
    /// Store this rule in a policy alongside custom check types.
    #[must_use]
    pub fn shared(self) -> Arc<dyn Check> {
        Arc::new(self)
    }

    fn reason(
        &self,
        attempt: &LoginAttempt,
        evidence: &Evidence<'_>,
    ) -> laravel::Result<Option<Reason>> {
        let trusted = evidence.trusted(attempt);
        let (check, score, reason) = match self {
            Self::NewDevice(score) => ("NewDevice", score, history::new_device(attempt, trusted)),
            Self::NewIp(score) => ("NewIp", score, history::new_ip(attempt, trusted)),
            Self::NewCountry(score) => {
                ("NewCountry", score, history::new_country(attempt, trusted))
            }
            Self::ImpossibleTravel {
                score,
                max_speed_kmh,
                min_distance_km,
            } => (
                "ImpossibleTravel",
                score,
                history::impossible_travel(attempt, trusted, *max_speed_kmh, *min_distance_km),
            ),
            Self::FailedAttempts {
                score,
                threshold,
                minutes,
            } => (
                "FailedAttempts",
                score,
                failures::failed_attempts(attempt, evidence.failures, *threshold, *minutes),
            ),
            Self::CredentialStuffing {
                score,
                threshold,
                minutes,
            } => (
                "CredentialStuffing",
                score,
                failures::credential_stuffing(attempt, evidence.failures, *threshold, *minutes),
            ),
            Self::SuspiciousUserAgent(score) => {
                ("SuspiciousUserAgent", score, client::user_agent(attempt))
            }
            Self::Country {
                score,
                allowed,
                blocked,
            } => ("Country", score, client::country(attempt, allowed, blocked)),
            Self::MultipleCountries { score, minutes } => (
                "MultipleCountries",
                score,
                history::multiple_countries(attempt, trusted, *minutes),
            ),
            Self::UnusualTime {
                score,
                minimum_logins,
                tolerance_hours,
                timezone,
            } => (
                "UnusualTime",
                score,
                history::unusual_time(
                    attempt,
                    trusted,
                    *minimum_logins,
                    *tolerance_hours,
                    timezone,
                )?,
            ),
            Self::IpReputation {
                score,
                flag_tor,
                minimum_abuse_score,
            } => (
                "IpReputation",
                score,
                client::reputation(evidence.reputation, *flag_tor, *minimum_abuse_score),
            ),
        };
        Ok(reason.map(|reason| Reason {
            check: check.into(),
            score: *score,
            reason,
        }))
    }
}

impl Check for Rule {
    fn failure_window(&self) -> Option<i64> {
        match self {
            Self::FailedAttempts { minutes, .. } | Self::CredentialStuffing { minutes, .. } => {
                Some(i64::from(*minutes) * 60)
            }
            _ => None,
        }
    }
    fn needs_reputation(&self) -> bool {
        matches!(self, Self::IpReputation { .. })
    }
    fn evaluate<'a>(
        &'a self,
        attempt: &'a LoginAttempt,
        evidence: &'a Evidence<'a>,
    ) -> Pin<Box<dyn Future<Output = laravel::Result<Option<Reason>>> + Send + 'a>> {
        Box::pin(async move { self.reason(attempt, evidence) })
    }
}

fn within(prior: &LoginAttempt, attempt: &LoginAttempt, minutes: u32) -> bool {
    prior.id != attempt.id
        && prior.created_at <= attempt.created_at
        && prior.created_at >= attempt.created_at.saturating_sub(i64::from(minutes) * 60)
}
