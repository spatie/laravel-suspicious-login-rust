//! Detection rules and the extension point for application checks.

use std::{collections::HashSet, fmt, future::Future, pin::Pin, sync::Arc};

use laravel::time::{Timestamp, tz::TimeZone};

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
    fn evaluate<'a>(
        &'a self,
        attempt: &'a LoginAttempt,
        evidence: &'a Evidence<'a>,
    ) -> Pin<Box<dyn Future<Output = laravel::Result<Option<Reason>>> + Send + 'a>>;
}

/// Shipped rules. Scores and rule-specific options are explicit, matching PHP's fluent checks.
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
    pub fn shared(self) -> Arc<dyn Check> {
        Arc::new(self)
    }

    fn reason(
        &self,
        attempt: &LoginAttempt,
        evidence: &Evidence<'_>,
    ) -> laravel::Result<Option<Reason>> {
        let flag = |check: &str, score, reason: String| {
            Some(Reason {
                check: check.into(),
                score,
                reason,
            })
        };
        let trusted: Vec<_> = evidence.trusted(attempt).collect();
        let country = attempt.location.as_ref().map(|l| l.country.as_str());
        let within = |prior: &&LoginAttempt, minutes: &u32| {
            prior.id != attempt.id
                && prior.created_at <= attempt.created_at
                && prior.created_at >= attempt.created_at.saturating_sub(i64::from(*minutes) * 60)
        };
        Ok(match self {
            Self::NewDevice(score)
                if !trusted.is_empty()
                    && !trusted.iter().any(|p| {
                        p.context.device_fingerprint == attempt.context.device_fingerprint
                    }) =>
            {
                flag("NewDevice", *score, "Login from a new device".into())
            }
            Self::NewIp(score)
                if !trusted.is_empty()
                    && !trusted.iter().any(|p| p.context.ip == attempt.context.ip) =>
            {
                flag(
                    "NewIp",
                    *score,
                    format!("Login from a new IP address ({})", attempt.context.ip),
                )
            }
            Self::NewCountry(score) => {
                let known: Vec<_> = trusted
                    .iter()
                    .filter_map(|p| p.location.as_ref().map(|l| l.country.as_str()))
                    .collect();
                country
                    .filter(|c| !known.is_empty() && !known.contains(c))
                    .and_then(|c| {
                        flag(
                            "NewCountry",
                            *score,
                            format!("Login from a new country ({c})"),
                        )
                    })
            }
            Self::ImpossibleTravel {
                score,
                max_speed_kmh,
                min_distance_km,
            } => {
                let previous = trusted
                    .iter()
                    .filter(|p| {
                        p.location
                            .as_ref()
                            .is_some_and(|l| l.latitude.is_some() && l.longitude.is_some())
                    })
                    .max_by_key(|p| p.created_at);
                if let (Some(current), Some(previous)) = (&attempt.location, previous) {
                    let distance = previous
                        .location
                        .as_ref()
                        .and_then(|l| l.distance_km(current));
                    let seconds = attempt
                        .created_at
                        .saturating_sub(previous.created_at)
                        .max(1) as f64;
                    distance
                        .filter(|d| {
                            *d >= *min_distance_km && *d / (seconds / 3600.0) > *max_speed_kmh
                        })
                        .and_then(|d| {
                            flag(
                                "ImpossibleTravel",
                                *score,
                                format!(
                                    "Impossible travel: {d:.0} km in {:.0} minutes",
                                    seconds / 60.0
                                ),
                            )
                        })
                } else {
                    None
                }
            }
            Self::FailedAttempts {
                score,
                threshold,
                minutes,
            } => {
                let count = evidence
                    .failures
                    .iter()
                    .filter(|p| {
                        !p.successful
                            && within(p, minutes)
                            && p.user_type == attempt.user_type
                            && ((attempt.user_id.is_some() && p.user_id == attempt.user_id)
                                || (attempt.identifier.is_some()
                                    && p.identifier == attempt.identifier))
                    })
                    .count();
                (count >= *threshold)
                    .then(|| {
                        flag(
                            "FailedAttempts",
                            *score,
                            format!("{count} failed login attempts in the last {minutes} minutes"),
                        )
                    })
                    .flatten()
            }
            Self::CredentialStuffing {
                score,
                threshold,
                minutes,
            } => {
                let accounts: HashSet<_> = evidence
                    .failures
                    .iter()
                    .filter(|p| {
                        !p.successful && within(p, minutes) && p.context.ip == attempt.context.ip
                    })
                    .filter_map(|p| p.identifier.as_deref())
                    .collect();
                (accounts.len() >= *threshold).then(|| flag("CredentialStuffing", *score, format!("This IP address failed to log in to {} accounts in the last {minutes} minutes", accounts.len()))).flatten()
            }
            Self::SuspiciousUserAgent(score) => {
                let agent = attempt
                    .context
                    .user_agent
                    .as_deref()
                    .unwrap_or_default()
                    .trim()
                    .to_lowercase();
                if agent.is_empty() {
                    flag(
                        "SuspiciousUserAgent",
                        *score,
                        "Login without a user agent".into(),
                    )
                } else {
                    [
                        "curl",
                        "wget",
                        "python-requests",
                        "python-urllib",
                        "go-http-client",
                        "java/",
                        "okhttp",
                        "libwww-perl",
                        "scrapy",
                        "headlesschrome",
                        "phantomjs",
                        "selenium",
                        "puppeteer",
                        "playwright",
                    ]
                    .iter()
                    .find(|p| agent.contains(**p))
                    .and_then(|p| {
                        flag(
                            "SuspiciousUserAgent",
                            *score,
                            format!("Login from an automated client ({p})"),
                        )
                    })
                }
            }
            Self::Country {
                score,
                allowed,
                blocked,
            } => country
                .filter(|c| {
                    blocked.iter().any(|b| b.eq_ignore_ascii_case(c))
                        || (!allowed.is_empty()
                            && !allowed.iter().any(|a| a.eq_ignore_ascii_case(c)))
                })
                .and_then(|c| {
                    flag(
                        "Country",
                        *score,
                        format!("Login from a country that is not allowed ({c})"),
                    )
                }),
            Self::MultipleCountries { score, minutes } => country
                .filter(|c| {
                    trusted.iter().any(|p| {
                        within(p, minutes) && p.location.as_ref().is_some_and(|l| l.country != *c)
                    })
                })
                .and_then(|_| {
                    flag(
                        "MultipleCountries",
                        *score,
                        format!("Logins from multiple countries in the last {minutes} minutes"),
                    )
                }),
            Self::UnusualTime {
                score,
                minimum_logins,
                tolerance_hours,
                timezone,
            } => {
                let zone = TimeZone::get(timezone)?;
                let hour = Timestamp::from_second(attempt.created_at)?
                    .to_zoned_datetime(zone.clone())
                    .hour();
                let mut previous = trusted.clone();
                previous.sort_by_key(|p| std::cmp::Reverse(p.created_at));
                previous.truncate(100);
                let mut familiar = false;
                for prior in &previous {
                    let difference = (Timestamp::from_second(prior.created_at)?
                        .to_zoned_datetime(zone.clone())
                        .hour()
                        - hour)
                        .unsigned_abs();
                    if difference.min(24 - difference) <= *tolerance_hours {
                        familiar = true;
                    }
                }
                (previous.len() >= *minimum_logins && !familiar)
                    .then(|| {
                        flag(
                            "UnusualTime",
                            *score,
                            format!("Login at an unusual time ({hour}:00)"),
                        )
                    })
                    .flatten()
            }
            Self::IpReputation {
                score,
                flag_tor,
                minimum_abuse_score,
            } => {
                if *flag_tor && evidence.reputation.tor {
                    flag("IpReputation", *score, "Login from a Tor exit node".into())
                } else {
                    evidence
                        .reputation
                        .abuse_score
                        .filter(|s| *s >= *minimum_abuse_score)
                        .and_then(|s| {
                            flag(
                                "IpReputation",
                                *score,
                                format!("Login from an IP address reported for abuse (score {s})"),
                            )
                        })
                }
            }
            _ => None,
        })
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
