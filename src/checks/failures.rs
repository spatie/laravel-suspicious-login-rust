use std::collections::HashSet;

use super::within;
use crate::LoginAttempt;

pub(super) fn failed_attempts(
    attempt: &LoginAttempt,
    failures: &[LoginAttempt],
    threshold: usize,
    minutes: u32,
) -> Option<String> {
    let count = failures
        .iter()
        .filter(|prior| {
            !prior.successful
                && within(prior, attempt, minutes)
                && prior.user_type == attempt.user_type
                && ((attempt.user_id.is_some() && prior.user_id == attempt.user_id)
                    || (attempt.identifier.is_some() && prior.identifier == attempt.identifier))
        })
        .count();
    (count >= threshold)
        .then(|| format!("{count} failed login attempts in the last {minutes} minutes"))
}

pub(super) fn credential_stuffing(
    attempt: &LoginAttempt,
    failures: &[LoginAttempt],
    threshold: usize,
    minutes: u32,
) -> Option<String> {
    let accounts: HashSet<_> = failures
        .iter()
        .filter(|prior| {
            !prior.successful
                && within(prior, attempt, minutes)
                && prior.context.ip == attempt.context.ip
        })
        .filter_map(|prior| prior.identifier.as_deref())
        .collect();
    (accounts.len() >= threshold).then(|| {
        format!(
            "This IP address failed to log in to {} accounts in the last {minutes} minutes",
            accounts.len(),
        )
    })
}
