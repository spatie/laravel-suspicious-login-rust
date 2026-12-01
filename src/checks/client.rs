use crate::{LoginAttempt, drivers::Reputation};

pub(super) fn user_agent(attempt: &LoginAttempt) -> Option<String> {
    let agent = attempt
        .context
        .user_agent
        .as_deref()
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    if agent.is_empty() {
        return Some("Login without a user agent".into());
    }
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
    .find(|pattern| agent.contains(**pattern))
    .map(|pattern| format!("Login from an automated client ({pattern})"))
}

pub(super) fn country(
    attempt: &LoginAttempt,
    allowed: &[String],
    blocked: &[String],
) -> Option<String> {
    let country = &attempt.location.as_ref()?.country;
    (blocked
        .iter()
        .any(|entry| entry.eq_ignore_ascii_case(country))
        || (!allowed.is_empty()
            && !allowed
                .iter()
                .any(|entry| entry.eq_ignore_ascii_case(country))))
    .then(|| format!("Login from a country that is not allowed ({country})"))
}

pub(super) fn reputation(
    reputation: &Reputation,
    flag_tor: bool,
    minimum_abuse_score: u32,
) -> Option<String> {
    if flag_tor && reputation.tor {
        return Some("Login from a Tor exit node".into());
    }
    reputation
        .abuse_score
        .filter(|score| *score >= minimum_abuse_score)
        .map(|score| format!("Login from an IP address reported for abuse (score {score})"))
}
