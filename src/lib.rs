#![doc = include_str!("../README.md")]

mod device;
mod storage;

use std::any::type_name;
use std::time::Duration;

use laravel::auth::{Auth, Authenticatable};
use laravel::container::{Inject, Registrar};
use laravel::event::{self, Event};
use laravel::foundation::ServiceProvider;
use laravel::hash::Password;
use laravel::http::Request;
use laravel::mail::{self, Mailable, Message};
use laravel::validation::InvalidInput;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub use device::{DeviceCookie, LoginContext};
pub use storage::{attempts_for, migrate, prune, trust};

/// A user who can receive login warnings. Returning `None` disables mail for this user.
pub trait LoginUser: Authenticatable {
    /// The verified or otherwise application-approved warning destination.
    fn suspicious_login_email(&self) -> Option<&str>;
}

/// The severity of an observed login, not proof of compromise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RiskLevel {
    /// Familiar context, or the first successful login.
    Low,
    /// One or more unfamiliar signals warrant a warning.
    Medium,
    /// The combined score reached the high-risk threshold.
    High,
}

/// Independently recorded reasons for a successful login's score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reason {
    /// No trusted login used this browser cookie.
    NewDevice,
    /// No trusted login used this client IP.
    NewIp,
    /// At least five rejected credentials for this identifier in the preceding 15 minutes.
    RecentFailures,
}

/// Persisted successful and failed authentication context. Passwords are never accepted here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginAttempt {
    /// Unique attempt identifier.
    pub id: String,
    /// Rust user type, separating independent authentication providers.
    pub user_type: String,
    /// JSON-encoded framework user ID; unknown on rejected credentials.
    pub user_id: Option<String>,
    /// Login identifier, retained for rejected credentials and failure-rate checks.
    pub identifier: Option<String>,
    /// Whether the real session guard completed authentication.
    pub successful: bool,
    /// Whether subsequent logins may use this attempt as familiar context.
    pub trusted: bool,
    /// Resolved client and browser context.
    pub context: LoginContext,
    /// Score for successful logins; rejected credentials are not risk-scored.
    pub risk_score: Option<u32>,
    /// Classified severity for successful logins.
    pub risk_level: Option<RiskLevel>,
    /// Signals that contributed to the score.
    pub reasons: Vec<Reason>,
    /// Unix seconds at observation time.
    pub created_at: i64,
}

/// Login monitoring and warning settings. Scores are device 40, IP 30 and recent failures 30.
#[derive(Debug, Clone)]
pub struct Config {
    /// Disable recording and warnings while retaining normal authentication.
    pub enabled: bool,
    /// Send warnings for medium and high risk. Monitoring never blocks a login.
    pub warnings: bool,
    /// Inclusive medium-risk threshold. Must be positive and below `high_threshold`.
    pub medium_threshold: u32,
    /// Inclusive high-risk threshold.
    pub high_threshold: u32,
    /// Named framework mailer, or the application's default.
    pub mailer: Option<String>,
    /// Build a warning message from the stored attempt. Recipient selection remains with the user.
    pub warning_message: fn(&LoginAttempt) -> laravel::Result<Message>,
    /// Attempts at or before `now - retention` are removed by [`SuspiciousLogin::prune`].
    pub retention: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: true,
            warnings: true,
            medium_threshold: 40,
            high_threshold: 70,
            mailer: None,
            warning_message,
            retention: Duration::from_secs(365 * 86_400),
        }
    }
}

/// Configuration or integration errors. Database, guard and mail errors retain framework types.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Risk thresholds must be ordered and nonzero.
    #[error("risk thresholds must satisfy 0 < medium < high")]
    InvalidThresholds,
    /// Retention must fit the stored Unix-second range and be at least one second.
    #[error("retention must be between one second and i64::MAX seconds")]
    InvalidRetention,
    /// The device middleware must run after cookie decryption on monitored routes.
    #[error("add DeviceCookie to the web middleware group before monitoring logins")]
    MissingDeviceMiddleware,
}

/// Register this provider once, then inject it into login handlers.
///
/// Laravel 0.1.0 has no auth events. Only the methods on this service are monitored;
/// direct `Auth::attempt` / `Auth::login`, remember restoration and API guards are not.
#[derive(Debug, Clone, Default)]
pub struct SuspiciousLogin {
    config: Config,
}

impl SuspiciousLogin {
    /// Validate settings before registering the provider.
    pub fn new(config: Config) -> Result<Self, Error> {
        if config.medium_threshold == 0 || config.medium_threshold >= config.high_threshold {
            return Err(Error::InvalidThresholds);
        }
        if config.retention.as_secs() == 0 || config.retention.as_secs() > i64::MAX as u64 {
            return Err(Error::InvalidRetention);
        }
        Ok(Self { config })
    }

    /// Authenticate using the real guard (including remember-me), recording its outcome.
    ///
    /// Credential rejection is preserved as the guard's validation error. Other guard errors
    /// are not misrecorded as bad passwords. Audit/mail errors propagate after authentication;
    /// they do not roll back an established session. Do not retry a login automatically.
    pub async fn attempt<U: LoginUser>(
        &self,
        auth: &Auth<U>,
        request: &Request,
        identifier: &str,
        password: &Password,
        remember: bool,
    ) -> laravel::Result<U> {
        if !self.config.enabled {
            return auth.attempt(identifier, password).remember(remember).await;
        }
        let context = LoginContext::from_request(request)?;
        match auth.attempt(identifier, password).remember(remember).await {
            Ok(user) => {
                self.observed::<U>(Some(&user), Some(identifier), context)
                    .await?;
                Ok(user)
            }
            Err(error) => {
                if error.is::<InvalidInput>() {
                    self.observed::<U>(None, Some(identifier), context).await?;
                }
                Err(error)
            }
        }
    }

    /// Monitor an explicit passwordless/social login using the real session guard.
    pub async fn login<U: LoginUser>(
        &self,
        auth: &Auth<U>,
        request: &Request,
        user: &U,
        remember: bool,
    ) -> laravel::Result<()> {
        if !self.config.enabled {
            return auth.login(user).remember(remember).await;
        }
        let context = LoginContext::from_request(request)?;
        auth.login(user).remember(remember).await?;
        self.observed::<U>(Some(user), None, context).await
    }

    async fn observed<U: LoginUser>(
        &self,
        user: Option<&U>,
        identifier: Option<&str>,
        context: LoginContext,
    ) -> laravel::Result<()> {
        event::dispatch(LoginObserved {
            attempt: LoginAttempt {
                id: Uuid::new_v4().to_string(),
                user_type: type_name::<U>().into(),
                user_id: user
                    .map(|user| serde_json::to_string(&user.auth_id()))
                    .transpose()?,
                identifier: identifier.map(str::to_owned),
                successful: user.is_some(),
                trusted: false,
                context,
                risk_score: None,
                risk_level: None,
                reasons: Vec::new(),
                created_at: laravel::now().timestamp().as_second(),
            },
            recipient: user
                .and_then(LoginUser::suspicious_login_email)
                .map(str::to_owned),
        })
        .await
    }

    /// Remove expired history, including trusted context. Run this from a daily scheduled task.
    pub async fn prune(&self) -> laravel::Result<u64> {
        prune(
            laravel::now()
                .timestamp()
                .as_second()
                .saturating_sub(self.config.retention.as_secs() as i64),
        )
        .await
    }
}

impl ServiceProvider for SuspiciousLogin {
    fn register(&self, app: &mut Registrar) {
        app.instance(self.clone());
        app.events().listen(record_login);
    }
}

struct LoginObserved {
    attempt: LoginAttempt,
    recipient: Option<String>,
}

/// Dispatched through Laravel after an attempt is persisted and before warning mail is sent.
#[derive(Debug, Clone)]
pub struct LoginAttemptRecorded(pub LoginAttempt);

async fn record_login(
    event: Event<LoginObserved>,
    service: Inject<SuspiciousLogin>,
) -> laravel::Result<()> {
    let mut attempt = event.attempt.clone();
    if attempt.successful {
        let trusted = storage::trusted_history(&attempt).await?;
        let mut score = 0;
        if !trusted.is_empty() {
            if !trusted
                .iter()
                .any(|prior| prior.context.device_fingerprint == attempt.context.device_fingerprint)
            {
                score += 40;
                attempt.reasons.push(Reason::NewDevice);
            }
            if !trusted
                .iter()
                .any(|prior| prior.context.ip == attempt.context.ip)
            {
                score += 30;
                attempt.reasons.push(Reason::NewIp);
            }
        }
        if storage::recent_failures(&attempt).await? >= 5 {
            score += 30;
            attempt.reasons.push(Reason::RecentFailures);
        }
        let level = if score >= service.config.high_threshold {
            RiskLevel::High
        } else if score >= service.config.medium_threshold {
            RiskLevel::Medium
        } else {
            RiskLevel::Low
        };
        attempt.risk_score = Some(score);
        attempt.risk_level = Some(level);
        // A warning-only login must not silently make a suspicious browser familiar.
        attempt.trusted = level == RiskLevel::Low;
    }
    storage::insert(&attempt).await?;
    event::dispatch(LoginAttemptRecorded(attempt.clone())).await?;
    if service.config.warnings
        && matches!(
            attempt.risk_level,
            Some(RiskLevel::Medium | RiskLevel::High)
        )
        && let Some(recipient) = &event.recipient
    {
        let mut pending = mail::to(recipient.as_str());
        if let Some(mailer) = &service.config.mailer {
            pending = pending.mailer(mailer);
        }
        pending
            .send(SuspiciousLoginMail {
                attempt,
                message: service.config.warning_message,
            })
            .await?;
    }
    Ok(())
}

/// A warning sent through the framework mail API; inspect it with `mail::fake()`.
#[derive(Debug)]
pub struct SuspiciousLoginMail {
    /// Persisted attempt that caused this warning.
    pub attempt: LoginAttempt,
    message: fn(&LoginAttempt) -> laravel::Result<Message>,
}

impl Mailable for SuspiciousLoginMail {
    fn build(&self) -> laravel::Result<Message> {
        (self.message)(&self.attempt)
    }
}

fn warning_message(attempt: &LoginAttempt) -> laravel::Result<Message> {
    Ok(Message::new().subject("Unusual login to your account").text(format!(
        "We noticed an unusual login to your account.\nTime (Unix seconds): {}\nIP address: {}\nBrowser: {}\nReasons: {:?}\nIf this wasn't you, change your password and contact support.",
        attempt.created_at, attempt.context.ip, attempt.context.user_agent.as_deref().unwrap_or("Unknown"), attempt.reasons
    )))
}

#[cfg(doctest)]
mod guide {
    include!(concat!(env!("OUT_DIR"), "/documentation.rs"));
}
