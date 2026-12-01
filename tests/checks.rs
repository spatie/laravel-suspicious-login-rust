//! Boundary cases ported from PHP ChecksTest.php and PresetsTest.php.

use spatie_suspicious_login::{
    LoginAttempt, LoginContext, RiskLevel,
    checks::{Check, Evidence, Rule},
    drivers::{Location, Reputation},
    policy::Policy,
};

fn attempt() -> LoginAttempt {
    LoginAttempt {
        id: "current".into(),
        user_type: "User".into(),
        user_id: Some("1".into()),
        identifier: Some("freek@example.test".into()),
        guard: Some("web".into()),
        successful: true,
        blocked: false,
        context: LoginContext {
            ip: "81.82.83.84".parse().unwrap(),
            user_agent: Some("Mozilla/5.0 Chrome/141.0 Safari/537.36".into()),
            device_fingerprint: "device".into(),
        },
        location: None,
        risk_score: None,
        risk_level: None,
        reasons: vec![],
        properties: serde_json::Map::new(),
        created_at: 1_800_014_400,
    }
}

fn prior() -> LoginAttempt {
    LoginAttempt {
        id: "previous".into(),
        created_at: attempt().created_at - 60,
        ..attempt()
    }
}
fn location(country: &str, lat: f64, lon: f64) -> Location {
    Location {
        country: country.into(),
        city: None,
        latitude: Some(lat),
        longitude: Some(lon),
    }
}

async fn flags(rule: Rule, attempt: &LoginAttempt, history: &[LoginAttempt]) -> bool {
    rule.evaluate(
        attempt,
        &Evidence {
            history,
            failures: history,
            reputation: &Reputation::default(),
        },
    )
    .await
    .unwrap()
    .is_some()
}

#[laravel::test]
async fn impossible_travel_respects_distance_error_and_speed() {
    for (latitude, longitude, minutes, suspicious) in [
        (40.7128, -74.0060, 60, true),
        (40.7128, -74.0060, 600, false),
        (50.8503, 4.3517, 1, false),
        (48.8566, 2.3522, 10, true),
    ] {
        let current = LoginAttempt {
            location: Some(location("BE", 51.2194, 4.4025)),
            ..attempt()
        };
        let previous = LoginAttempt {
            location: Some(location("XX", latitude, longitude)),
            created_at: current.created_at - minutes * 60,
            ..prior()
        };
        assert_eq!(
            flags(
                Rule::ImpossibleTravel {
                    score: 60,
                    max_speed_kmh: 900.0,
                    min_distance_km: 300.0
                },
                &current,
                &[previous]
            )
            .await,
            suspicious,
            "{latitude},{longitude} in {minutes} minutes"
        );
    }
}

#[laravel::test]
async fn credential_stuffing_counts_distinct_accounts_for_the_same_ip_only() {
    let current = attempt();
    let mut failures: Vec<_> = (0..10)
        .map(|i| LoginAttempt {
            id: i.to_string(),
            successful: false,
            ..prior()
        })
        .collect();
    let rule = || Rule::CredentialStuffing {
        score: 40,
        threshold: 5,
        minutes: 60,
    };
    assert!(!flags(rule(), &current, &failures).await);
    for i in 1..5 {
        failures.push(LoginAttempt {
            id: format!("other-{i}"),
            identifier: Some(format!("user{i}@example.test")),
            successful: false,
            ..prior()
        });
    }
    assert!(flags(rule(), &current, &failures).await);
    assert!(
        !flags(
            rule(),
            &LoginAttempt {
                context: LoginContext {
                    ip: "9.9.9.9".parse().unwrap(),
                    ..current.context.clone()
                },
                ..current
            },
            &failures
        )
        .await
    );
}

#[laravel::test]
async fn failed_attempts_use_inclusive_window_threshold_and_account_scope() {
    let current = attempt();
    let mut failures = vec![
        LoginAttempt {
            id: "inside".into(),
            successful: false,
            created_at: current.created_at - 300,
            ..prior()
        },
        LoginAttempt {
            id: "boundary".into(),
            successful: false,
            created_at: current.created_at - 900,
            ..prior()
        },
    ];
    let rule = || Rule::FailedAttempts {
        score: 30,
        threshold: 2,
        minutes: 15,
    };
    assert!(flags(rule(), &current, &failures).await);
    failures[1].created_at -= 1;
    for (id, user_id, identifier, time) in [
        ("other-user", Some("2"), Some("other@example.test"), -5),
        ("future", Some("1"), None, 1),
    ] {
        failures.push(LoginAttempt {
            id: id.into(),
            user_id: user_id.map(Into::into),
            identifier: identifier.map(Into::into),
            successful: false,
            created_at: current.created_at + time,
            ..prior()
        });
    }
    assert!(!flags(rule(), &current, &failures).await);
    failures.push(LoginAttempt {
        id: "unknown-user".into(),
        user_id: None,
        successful: false,
        ..prior()
    });
    assert!(
        flags(rule(), &current, &failures).await,
        "guard failures can be matched by their non-secret identifier"
    );
}

#[laravel::test]
async fn local_hours_are_circular_and_need_enough_history() {
    // This timestamp is midnight UTC, independent of the system's timezone.
    let midnight = "2026-11-13T00:00:00Z"
        .parse::<laravel::time::Timestamp>()
        .unwrap()
        .as_second();
    for (usual, hour, expected) in [(23, 1, false), (23, 2, true), (9, 15, true)] {
        let current = LoginAttempt {
            created_at: midnight + hour * 3600,
            ..attempt()
        };
        let mut history: Vec<_> = (1..=10)
            .map(|day| LoginAttempt {
                id: day.to_string(),
                created_at: midnight - day * 86400 + usual * 3600 + 1800,
                ..prior()
            })
            .collect();
        let rule = || Rule::UnusualTime {
            score: 15,
            minimum_logins: 10,
            tolerance_hours: 2,
            timezone: "UTC".into(),
        };
        assert_eq!(flags(rule(), &current, &history).await, expected);
        history.pop();
        assert!(!flags(rule(), &current, &history).await);
    }
}

#[laravel::test]
async fn country_checks_ignore_unknown_and_untrusted_history() {
    let current = LoginAttempt {
        location: Some(location("BE", 51.0, 4.0)),
        ..attempt()
    };
    let other = LoginAttempt {
        location: Some(location("US", 40.0, -74.0)),
        ..prior()
    };
    for previous in [
        LoginAttempt {
            successful: false,
            ..other.clone()
        },
        LoginAttempt {
            blocked: true,
            ..other.clone()
        },
        LoginAttempt {
            user_id: Some("2".into()),
            ..other.clone()
        },
        LoginAttempt {
            created_at: current.created_at + 1,
            ..other.clone()
        },
        prior(),
    ] {
        assert!(
            !flags(
                Rule::MultipleCountries {
                    score: 40,
                    minutes: 60
                },
                &current,
                &[previous]
            )
            .await
        );
    }
    assert!(flags(Rule::NewCountry(30), &current, std::slice::from_ref(&other)).await);
    assert!(!flags(Rule::NewCountry(30), &current, &[prior()]).await);
    for (seconds, minutes, expected) in [
        (1800, 60, true),
        (3600, 60, true),
        (3601, 60, false),
        (600, 15, true),
        (901, 15, false),
        (5400, 120, true),
    ] {
        assert_eq!(
            flags(
                Rule::MultipleCountries { score: 55, minutes },
                &current,
                &[LoginAttempt {
                    created_at: current.created_at - seconds,
                    ..other.clone()
                }]
            )
            .await,
            expected
        );
    }
    assert!(
        flags(
            Rule::Country {
                score: 50,
                allowed: vec!["be".into()],
                blocked: vec!["BE".into()]
            },
            &current,
            &[]
        )
        .await
    );
    assert!(
        !flags(
            Rule::Country {
                score: 50,
                allowed: vec!["be".into(), "nl".into()],
                blocked: vec!["kp".into()]
            },
            &current,
            &[]
        )
        .await
    );
    assert!(
        flags(
            Rule::Country {
                score: 50,
                allowed: vec!["nl".into()],
                blocked: vec![]
            },
            &current,
            &[]
        )
        .await
    );
}

#[laravel::test]
async fn only_successful_unblocked_history_establishes_device_and_ip_familiarity() {
    let current = attempt();
    let different = LoginAttempt {
        context: LoginContext {
            ip: "5.6.7.8".parse().unwrap(),
            device_fingerprint: "other".into(),
            ..current.context.clone()
        },
        ..prior()
    };
    for rule in [Rule::NewDevice(25), Rule::NewIp(10)] {
        assert!(!flags(rule.clone(), &current, &[]).await);
        assert!(
            !flags(
                rule.clone(),
                &current,
                &[LoginAttempt {
                    blocked: true,
                    ..different.clone()
                }]
            )
            .await
        );
        assert!(flags(rule.clone(), &current, std::slice::from_ref(&different)).await);
        assert!(!flags(rule, &current, &[prior()]).await);
    }
}

#[laravel::test]
async fn user_agent_and_reputation_rules_cover_unknown_evidence_and_allow_tor() {
    for (agent, expected) in [
        (Some("Mozilla/5.0 Chrome/141.0 Safari/537.36"), false),
        (Some("curl/8.4.0"), true),
        (
            Some("Mozilla/5.0 HeadlessChrome/141.0.0.0 Safari/537.36"),
            true,
        ),
        (None, true),
    ] {
        let current = LoginAttempt {
            context: LoginContext {
                user_agent: agent.map(Into::into),
                ..attempt().context
            },
            ..attempt()
        };
        assert_eq!(
            flags(Rule::SuspiciousUserAgent(20), &current, &[]).await,
            expected
        );
    }
    for (tor, abuse_score, flag_tor, expected) in [
        (true, None, true, true),
        (true, None, false, false),
        (false, Some(49), true, false),
        (false, Some(50), true, true),
        (false, None, true, false),
    ] {
        let result = Rule::IpReputation {
            score: 50,
            flag_tor,
            minimum_abuse_score: 50,
        }
        .evaluate(
            &attempt(),
            &Evidence {
                history: &[],
                failures: &[],
                reputation: &Reputation { tor, abuse_score },
            },
        )
        .await
        .unwrap();
        assert_eq!(result.is_some(), expected);
    }
}

#[laravel::test]
fn thresholds_match_php_including_zero() {
    for (score, expected) in [
        (0, RiskLevel::Low),
        (39, RiskLevel::Low),
        (40, RiskLevel::Medium),
        (69, RiskLevel::Medium),
        (70, RiskLevel::High),
    ] {
        assert_eq!(Policy::default().risk_level(score), expected);
    }
    let policy = Policy {
        medium_threshold: 0,
        high_threshold: 63,
        ..Policy::monitor_only()
    };
    assert!(policy.validate().is_ok());
    assert_eq!(policy.risk_level(0), RiskLevel::Medium);
    assert_eq!(policy.risk_level(63), RiskLevel::High);
}
