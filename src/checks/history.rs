use std::{cmp::Reverse, time::Duration};

use laravel::time::{Timestamp, tz::TimeZone};

use super::within;
use crate::LoginAttempt;

pub(super) fn new_device<'a>(
    attempt: &LoginAttempt,
    history: impl Iterator<Item = &'a LoginAttempt>,
) -> Option<String> {
    let mut history = history.peekable();
    (history.peek().is_some()
        && !history
            .any(|prior| prior.context.device_fingerprint == attempt.context.device_fingerprint))
    .then(|| "Login from a new device".into())
}

pub(super) fn new_ip<'a>(
    attempt: &LoginAttempt,
    history: impl Iterator<Item = &'a LoginAttempt>,
) -> Option<String> {
    let mut history = history.peekable();
    (history.peek().is_some() && !history.any(|prior| prior.context.ip == attempt.context.ip))
        .then(|| format!("Login from a new IP address ({})", attempt.context.ip))
}

pub(super) fn new_country<'a>(
    attempt: &LoginAttempt,
    history: impl Iterator<Item = &'a LoginAttempt>,
) -> Option<String> {
    let country = &attempt.location.as_ref()?.country;
    let mut known = false;
    for location in history.filter_map(|prior| prior.location.as_ref()) {
        if location.country == *country {
            return None;
        }
        known = true;
    }
    known.then(|| format!("Login from a new country ({country})"))
}

pub(super) fn impossible_travel<'a>(
    attempt: &LoginAttempt,
    history: impl Iterator<Item = &'a LoginAttempt>,
    max_speed_kmh: f64,
    min_distance_km: f64,
) -> Option<String> {
    let current = attempt.location.as_ref()?;
    let previous = history
        .filter(|prior| {
            prior
                .location
                .as_ref()
                .is_some_and(|location| location.latitude.is_some() && location.longitude.is_some())
        })
        .max_by_key(|prior| prior.created_at)?;
    let distance = previous.location.as_ref()?.distance_km(current)?;
    let seconds = Duration::from_secs(
        attempt
            .created_at
            .saturating_sub(previous.created_at)
            .max(1)
            .unsigned_abs(),
    )
    .as_secs_f64();
    (distance >= min_distance_km && distance / (seconds / 3600.0) > max_speed_kmh).then(|| {
        format!(
            "Impossible travel: {distance:.0} km in {:.0} minutes",
            seconds / 60.0
        )
    })
}

pub(super) fn multiple_countries<'a>(
    attempt: &LoginAttempt,
    mut history: impl Iterator<Item = &'a LoginAttempt>,
    minutes: u32,
) -> Option<String> {
    let country = &attempt.location.as_ref()?.country;
    history
        .any(|prior| {
            within(prior, attempt, minutes)
                && prior
                    .location
                    .as_ref()
                    .is_some_and(|location| location.country != *country)
        })
        .then(|| format!("Logins from multiple countries in the last {minutes} minutes"))
}

pub(super) fn unusual_time<'a>(
    attempt: &LoginAttempt,
    history: impl Iterator<Item = &'a LoginAttempt>,
    minimum_logins: usize,
    tolerance_hours: u8,
    timezone: &str,
) -> laravel::Result<Option<String>> {
    let zone = TimeZone::get(timezone)?;
    let hour = Timestamp::from_second(attempt.created_at)?
        .to_zoned_datetime(zone.clone())
        .hour();
    let mut previous: Vec<_> = history.collect();
    previous.sort_by_key(|prior| Reverse(prior.created_at));
    previous.truncate(100);
    let mut familiar = false;
    for prior in &previous {
        let difference = (Timestamp::from_second(prior.created_at)?
            .to_zoned_datetime(zone.clone())
            .hour()
            - hour)
            .unsigned_abs();
        if difference.min(24 - difference) <= tolerance_hours {
            familiar = true;
        }
    }
    Ok((previous.len() >= minimum_logins && !familiar)
        .then(|| format!("Login at an unusual time ({hour}:00)")))
}
