//! Native environment parsing and package validation.

use laravel::config::Env;
use spatie_suspicious_login::{
    Config,
    drivers::{LocationDriver, ReputationSource},
    policy::Policy,
};
use std::time::Duration;

#[laravel::test]
fn typed_environment_settings_and_invalid_values_use_framework_validation() {
    let env = Env::from_iter([
        ("SUSPICIOUS_LOGIN_ENABLED", "false"),
        ("SUSPICIOUS_LOGIN_MEDIUM_THRESHOLD", "0"),
        ("SUSPICIOUS_LOGIN_HIGH_THRESHOLD", "63"),
        ("SUSPICIOUS_LOGIN_RETENTION_DAYS", "30"),
        ("SUSPICIOUS_LOGIN_GEOLOCATION", "cloudflare"),
        ("SUSPICIOUS_LOGIN_IP_REPUTATION", "abuseipdb"),
        ("ABUSEIPDB_KEY", "test-key"),
        ("SUSPICIOUS_LOGIN_QUEUE_CONNECTION", "security"),
        ("SUSPICIOUS_LOGIN_QUEUE", "warnings"),
    ]);
    let config = Config::from_env(&env);
    assert!(!config.enabled);
    assert_eq!(
        (config.policy.medium_threshold, config.policy.high_threshold),
        (0, 63)
    );
    assert_eq!(config.retention, Duration::from_secs(30 * 86400));
    assert!(matches!(
        config.geolocation.driver,
        LocationDriver::Cloudflare
    ));
    assert!(matches!(
        config.reputation.source,
        ReputationSource::AbuseIpDb(_)
    ));
    assert_eq!(config.queue_connection.as_deref(), Some("security"));
    assert_eq!(config.queue.as_deref(), Some("warnings"));
    assert!(config.validate().is_ok());
    assert!(env.validate().is_ok());
    let invalid = Env::from_iter([
        ("SUSPICIOUS_LOGIN_ENABLED", "maybe"),
        ("SUSPICIOUS_LOGIN_HIGH_THRESHOLD", "many"),
    ]);
    Config::from_env(&invalid);
    assert!(invalid.validate().is_err());
}

#[laravel::test]
fn unordered_thresholds_and_invalid_retention_are_rejected() {
    for (medium_threshold, high_threshold) in [(40, 40), (71, 70)] {
        assert!(
            Config {
                policy: Policy {
                    medium_threshold,
                    high_threshold,
                    ..Default::default()
                },
                ..Default::default()
            }
            .validate()
            .is_err()
        );
    }
    for retention in [Duration::ZERO, Duration::from_secs(u64::MAX)] {
        assert!(
            Config {
                retention,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
    }
}
