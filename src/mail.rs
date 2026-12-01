use laravel::mail::{Mailable, Message};

use crate::LoginAttempt;

/// Selected native mailable. Override the type in `service_provider_with`, retaining native
/// mail rendering, fakes and queued delivery rather than implementing a parallel mail system.
pub trait WarningMail: Mailable {
    /// Construct from the persisted observation.
    fn for_attempt(attempt: LoginAttempt) -> Self;
    /// Optional type-specific queue connection, taking precedence over package config.
    fn queue_connection(&self) -> Option<&str> {
        None
    }
    /// Optional type-specific queue, taking precedence over package config.
    fn queue(&self) -> Option<&str> {
        None
    }
}

/// Default queued warning, inspectable with `laravel::mail::fake()`.
#[derive(Debug)]
pub struct SuspiciousLoginMail {
    /// Persisted observation.
    pub attempt: LoginAttempt,
}

impl WarningMail for SuspiciousLoginMail {
    fn for_attempt(attempt: LoginAttempt) -> Self {
        Self { attempt }
    }
}

impl Mailable for SuspiciousLoginMail {
    fn build(&self) -> laravel::Result<Message> {
        let attempt = &self.attempt;
        let place = attempt.location.as_ref().map_or_else(
            || "Unknown".into(),
            |l| match &l.city {
                Some(city) => format!("{city}, {}", l.country),
                None => l.country.clone(),
            },
        );
        let time = laravel::time::Timestamp::from_second(attempt.created_at)?;
        let reasons = attempt
            .reasons
            .iter()
            .map(|r| r.reason.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        // Plain text cannot interpret untrusted user-agent or custom-reason markup.
        Ok(Message::new()
            .subject(format!(
                "Suspicious login to your {} account",
                laravel::config().app.name
            ))
            .text(format!(
                "We noticed a suspicious login to your account.\n\
                 Time: {time}\n\
                 IP address: {ip}\n\
                 Location: {place}\n\
                 Device: {device}\n\
                 {reasons}\n\
                 If this wasn't you, change your password right away.",
                ip = attempt.context.ip,
                device = attempt.context.user_agent.as_deref().unwrap_or("Unknown"),
            )))
    }
}
