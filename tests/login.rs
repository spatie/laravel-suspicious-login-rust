//! Native HTTP/session integration, including PHP `LoginFlowTest` and `DeviceFingerprinterTest` cases.
#![cfg(feature = "sqlite")]

mod support;

use laravel::{
    Application,
    auth::Auth,
    container::Inject,
    db::{self, col},
    event,
    hash::Password,
    http::{Request, Response, client},
    mail,
    testing::{MakesHttpRequests, TestResponse},
    time::{Timestamp, ToSpan},
};
use serde::Deserialize;
use spatie_suspicious_login::{
    AttemptModel, AttemptRecord, Config, DeviceCookie, LoginAttempt, LoginAttemptRecorded,
    LoginOptions, Reason, RiskLevel, SuspiciousLogin, SuspiciousLoginBlocked,
    SuspiciousLoginDetected, SuspiciousLoginMail,
    checks::{Check, Evidence},
    drivers::Geolocation,
    policy::{Action, LoginAction, Policy},
    service_provider,
};
use std::{future::Future, pin::Pin, sync::Arc};
use support::User;

#[derive(Deserialize, laravel::validation::Validate)]
struct Credentials {
    email: String,
    password: Password,
    #[serde(default)]
    remember: bool,
}

async fn login(
    auth: Auth<User>,
    monitor: Inject<SuspiciousLogin>,
    request: Request,
) -> laravel::Result<Response> {
    let credentials: Credentials = request.json()?;
    let user = monitor
        .attempt(
            &auth,
            &request,
            &credentials.email,
            &credentials.password,
            credentials.remember,
        )
        .await?;
    Ok(Response::new(user.email))
}

fn configured(config: Config) -> Application {
    support::builder()
        .with_providers(|providers| { providers.add(service_provider()); })
        .with_config(move |settings, _| { settings.set(config.clone()); })
        .with_middleware(|middleware, _| {
            middleware.trust_proxies(["10.0.0.0/8"]);
            middleware.web(|web| { web.append(DeviceCookie); });
        })
        .with_events(|events, _| {
            events.listen(|event: event::Event<SuspiciousLoginBlocked>| async move {
                if event.0.property("fail_blocked_listener") == Some(&serde_json::json!(true)) {
                    return Err(std::io::Error::other("blocked listener unavailable").into());
                }
                Ok::<_,laravel::Error>(())
            });
        })
        .with_routing(|routing, _| {
            routing.web(|routes| {
                routes.post("/login", login);
                routes.post("/admin-login", |auth: Auth<User>, monitor: Inject<SuspiciousLogin>, request: Request| async move {
                    let user = User::find(1).await?.unwrap(); monitor.login(&auth, &request, &user, false).await?; Ok::<_, laravel::Error>("logged in")
                });
                routes.post("/manual", |monitor: Inject<SuspiciousLogin>, request: Request| async move {
                    let user = User::find(1).await?.unwrap();
                    let options = LoginOptions { properties: serde_json::json!({"tenant": "explicit", "region": {"code": "eu"}}).as_object().unwrap().clone(), guard: Some("api".into()), ..Default::default() };
                    monitor.record_success(&user, &request, options).await?;
                    monitor.record_failed::<User>(None, &request, LoginOptions { identifier: Some("unknown@example.test".into()), ..Default::default() }).await?;
                    Ok::<_, laravel::Error>("recorded")
                });
                routes.post("/bare-login", |auth: Auth<User>| async move { auth.attempt("reader@example.test", &Password::from("secret-password")).await?; Ok::<_, laravel::Error>("unmonitored") });
            });
        }).create()
}

fn application() -> Application {
    configured(Config {
        geolocation: Geolocation::disabled(),
        ..Default::default()
    })
}

async fn attempt(
    app: &Application,
    cookie: Option<&str>,
    ip: [u8; 4],
    email: &str,
    password: &str,
) -> TestResponse {
    let mut request = app
        .post("/login")
        .with_ip(ip)
        .header("user-agent", "Mozilla Chrome/141.0 Safari/537.36")
        .json(serde_json::json!({"email":email, "password":password}));
    if let Some(cookie) = cookie {
        request = request.cookie("suspicious_login_device", cookie);
    }
    request.await
}

async fn records() -> laravel::Result<Vec<LoginAttempt>> {
    AttemptRecord::query()
        .order_by(col("observed_at").asc())
        .get()
        .await?
        .iter()
        .map(AttemptModel::attempt)
        .collect()
}

#[laravel::test(app = application)]
async fn warning_only_logins_become_familiar(app: Application) -> laravel::Result<()> {
    let mail = mail::fake();
    let events = event::fake()
        .only::<LoginAttemptRecorded>()
        .only::<SuspiciousLoginDetected>();
    attempt(
        &app,
        None,
        [81, 82, 83, 84],
        "reader@example.test",
        "secret-password",
    )
    .await
    .assert_ok();
    for _ in 0..5 {
        attempt(&app, None, [5, 6, 7, 8], "reader@example.test", "wrong")
            .await
            .assert_status(422);
    }
    app.travel(1.minutes());
    let response = attempt(
        &app,
        None,
        [5, 6, 7, 8],
        "reader@example.test",
        "secret-password",
    )
    .await;
    response.assert_ok();
    app.get("/me")
        .with_cookies_from(&response)
        .await
        .assert_see("reader@example.test");
    let monitor = app.resolve::<SuspiciousLogin>().await;
    let successes = monitor.attempts_for::<User>(&1).await?;
    let unusual = successes.iter().find(|a| a.risk_score == Some(65)).unwrap();
    assert_eq!(
        unusual
            .reasons
            .iter()
            .map(|r| r.check.as_str())
            .collect::<Vec<_>>(),
        ["NewDevice", "NewIp", "FailedAttempts"]
    );
    assert_eq!(unusual.risk_level, Some(RiskLevel::Medium));
    events
        .assert_dispatched_times::<LoginAttemptRecorded>(7)
        .assert_dispatched_where::<SuspiciousLoginDetected>(|e| e.0.id == unusual.id);
    mail.assert_queued_where::<SuspiciousLoginMail>(|q| {
        q.has_to("reader@example.test") && q.mailable().attempt.id == unusual.id
    });
    let returning = attempt(
        &app,
        response.cookie("suspicious_login_device").as_deref(),
        [5, 6, 7, 8],
        "reader@example.test",
        "secret-password",
    )
    .await;
    returning.assert_ok();
    assert_eq!(
        records()
            .await?
            .iter()
            .filter(|a| a.successful && a.risk_score == Some(30))
            .count(),
        1
    );
    Ok(())
}

#[laravel::test(app = application)]
async fn failures_never_store_passwords_or_seed_trust_and_infrastructure_errors_are_not_failures(
    app: Application,
) -> laravel::Result<()> {
    let mail = mail::fake();
    attempt(
        &app,
        None,
        [81, 82, 83, 84],
        "reader@example.test",
        "incorrect-password",
    )
    .await
    .assert_status(422);
    attempt(
        &app,
        None,
        [81, 82, 83, 84],
        "unknown@example.test",
        "another-secret",
    )
    .await
    .assert_status(422);
    assert!(
        records()
            .await?
            .iter()
            .all(|a| !a.successful && !a.blocked && a.risk_score.is_none() && a.user_id.is_none())
    );
    let payloads: Vec<String> = db::table("suspicious_login_attempts")
        .select(["data"])
        .get()
        .await?;
    assert!(
        payloads
            .iter()
            .all(|data| !data.contains("incorrect-password") && !data.contains("another-secret"))
    );
    attempt(
        &app,
        None,
        [9, 8, 7, 6],
        "reader@example.test",
        "secret-password",
    )
    .await
    .assert_ok();
    assert_eq!(
        records()
            .await?
            .iter()
            .find(|a| a.successful)
            .unwrap()
            .risk_score,
        Some(0)
    );
    db::default_connection()?.schema().drop("users").await?;
    attempt(
        &app,
        None,
        [1, 2, 3, 4],
        "reader@example.test",
        "secret-password",
    )
    .await
    .assert_internal_server_error();
    assert_eq!(records().await?.len(), 3);
    mail.assert_nothing_sent();
    Ok(())
}

#[laravel::test(app = application)]
async fn only_rejected_passwords_are_recorded_when_login_is_throttled(
    app: Application,
) -> laravel::Result<()> {
    let mut rejected_passwords = 0;
    for _ in 0..6 {
        let response = attempt(&app, None, [81, 82, 83, 84], "reader@example.test", "wrong").await;
        if response.status() == 429 {
            response.assert_status(429);
        } else {
            response.assert_status(422);
            rejected_passwords += 1;
        }
    }
    assert!(rejected_passwords >= 5);
    assert_eq!(records().await?.len(), rejected_passwords);
    Ok(())
}

fn blocking() -> Application {
    configured(Config {
        geolocation: Geolocation::disabled(),
        policy: Policy {
            medium_threshold: 20,
            high_threshold: 50,
            on_medium: vec![Action::Notify, Action::Block],
            on_high: vec![Action::Block],
            blocked_response: |_| {
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "requires verification",
                )
                .into()
            },
            ..Default::default()
        },
        ..Default::default()
    })
}

#[laravel::test(app = blocking)]
async fn blocking_persists_emits_events_and_logs_out_before_custom_response(
    app: Application,
) -> laravel::Result<()> {
    let mail = mail::fake();
    let events = event::fake().only::<SuspiciousLoginBlocked>();
    let response = app.post("/login").with_ip([81,82,83,84]).header("user-agent","curl/8.0").json(serde_json::json!({"email":"reader@example.test", "password":"secret-password", "remember":true})).await;
    response
        .assert_internal_server_error()
        .assert_reported::<std::io::Error>();
    app.get("/me")
        .with_cookies_from(&response)
        .await
        .assert_see("guest");
    let rows = records().await?;
    assert!(rows[0].blocked);
    assert_eq!(rows[0].risk_level, Some(RiskLevel::Medium));
    events
        .assert_dispatched_where::<SuspiciousLoginBlocked>(|e| e.0.blocked && e.0.id == rows[0].id);
    mail.assert_queued_times::<SuspiciousLoginMail>(1);
    Ok(())
}

fn disabled() -> Application {
    configured(Config {
        enabled: false,
        policy: Policy::none(),
        geolocation: Geolocation::default(),
        properties: |_, _| {
            serde_json::json!({"tenant":"callback", "source":"api"})
                .as_object()
                .unwrap()
                .clone()
        },
        ..Default::default()
    })
}

#[laravel::test(app = disabled)]
async fn disabled_helpers_leave_manual_recording_and_properties_available(
    app: Application,
) -> laravel::Result<()> {
    let http = client::fake().prevent_stray_requests();
    let mail = mail::fake();
    attempt(
        &app,
        None,
        [81, 82, 83, 84],
        "reader@example.test",
        "secret-password",
    )
    .await
    .assert_ok();
    attempt(&app, None, [81, 82, 83, 84], "reader@example.test", "wrong")
        .await
        .assert_status(422);
    assert_eq!(records().await?.len(), 0);
    app.post("/manual")
        .with_ip([81, 82, 83, 84])
        .await
        .assert_ok();
    let rows = records().await?;
    let success = rows.iter().find(|a| a.successful).unwrap();
    assert_eq!(
        success.property("tenant"),
        Some(&serde_json::json!("explicit"))
    );
    assert_eq!(success.property("source"), Some(&serde_json::json!("api")));
    assert_eq!(
        success.property("region.code"),
        Some(&serde_json::json!("eu"))
    );
    assert!(
        rows.iter()
            .all(|a| a.risk_score.is_none() && a.location.is_none())
    );
    http.assert_nothing_sent();
    mail.assert_nothing_sent();
    Ok(())
}

#[derive(Debug)]
struct TenantCheck;
impl Check for TenantCheck {
    fn evaluate<'a>(
        &'a self,
        attempt: &'a LoginAttempt,
        _: &'a Evidence<'a>,
    ) -> Pin<Box<dyn Future<Output = laravel::Result<Option<Reason>>> + Send + 'a>> {
        Box::pin(async move {
            Ok(attempt.property("tenant").map(|tenant| Reason {
                check: "Tenant".into(),
                score: 150,
                reason: format!("Login to tenant {tenant}"),
            }))
        })
    }
}

#[derive(Debug)]
struct RecordAction;
impl LoginAction for RecordAction {
    fn execute<'a>(
        &'a self,
        attempt: &'a LoginAttempt,
    ) -> Pin<Box<dyn Future<Output = laravel::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            assert!(AttemptRecord::find(&attempt.id).await?.is_some());
            event::dispatch(CustomActionRan).await
        })
    }
}
struct CustomActionRan;

fn custom_policy() -> Application {
    configured(Config {
        geolocation: Geolocation::disabled(),
        properties: |_, _| {
            serde_json::json!({"tenant":"acme"})
                .as_object()
                .unwrap()
                .clone()
        },
        policy_resolver: Some(|attempt| {
            assert!(attempt.property("tenant").is_some());
            Policy {
                checks: vec![Arc::new(TenantCheck)],
                on_medium: vec![Action::Notify],
                on_high: vec![Action::Custom(Arc::new(RecordAction))],
                ..Policy::default()
            }
        }),
        ..Default::default()
    })
}

#[laravel::test(app = custom_policy)]
async fn selected_custom_checks_actions_and_score_cap_survive_persistence(
    app: Application,
) -> laravel::Result<()> {
    let mail = mail::fake();
    let events = event::fake().only::<CustomActionRan>();
    attempt(
        &app,
        None,
        [81, 82, 83, 84],
        "reader@example.test",
        "secret-password",
    )
    .await
    .assert_ok();
    assert_eq!(records().await?[0].risk_score, Some(100));
    events.assert_dispatched_times::<CustomActionRan>(1);
    mail.assert_nothing_sent();
    // Failing credentials must not run the policy resolver or actions.
    attempt(&app, None, [81, 82, 83, 84], "reader@example.test", "wrong")
        .await
        .assert_status(422);
    events.assert_dispatched_times::<CustomActionRan>(1);
    Ok(())
}

#[laravel::test(app = application)]
async fn standalone_assessment_has_no_persistence_events_actions_or_location_requests(
    app: Application,
) -> laravel::Result<()> {
    let http = client::fake().prevent_stray_requests();
    let mail = mail::fake();
    let events = event::fake()
        .only::<LoginAttemptRecorded>()
        .only::<SuspiciousLoginDetected>();
    let user = User::find(1).await?.unwrap();
    let mut attempt = LoginAttempt::new(
        Some(&user),
        true,
        spatie_suspicious_login::LoginContext {
            ip: "81.82.83.84".parse().unwrap(),
            user_agent: Some("curl/8.0".into()),
            device_fingerprint: "device".into(),
        },
    )?;
    app.resolve::<SuspiciousLogin>()
        .await
        .assess(&mut attempt)
        .await?;
    assert_eq!(attempt.risk_score, Some(20));
    assert_eq!(AttemptRecord::query().count().await?, 0);
    events.assert_nothing_dispatched();
    http.assert_nothing_sent();
    mail.assert_nothing_sent();
    Ok(())
}

#[laravel::test(app = application)]
async fn cookie_fingerprint_preserves_the_stored_lowercase_sha256(
    app: Application,
) -> laravel::Result<()> {
    let mail = mail::fake();
    let cookie = "00112233-4455-4677-8899-aabbccddeeff";
    for _ in 0..2 {
        let response = attempt(
            &app,
            Some(cookie),
            [81, 82, 83, 84],
            "reader@example.test",
            "secret-password",
        )
        .await;
        response.assert_ok();
        assert_eq!(
            response.cookie("suspicious_login_device").as_deref(),
            Some(cookie)
        );
        app.travel(1.seconds());
    }
    let attempts = records().await?;
    assert_eq!(attempts.len(), 2);
    for attempt in &attempts {
        assert_eq!(
            attempt.context.device_fingerprint,
            "18a9ef1aae7e35545addbece5cc6b061e2a8ac4c299e9311235bef392addc124"
        );
    }
    assert_eq!(attempts[1].risk_score, Some(0));
    mail.assert_nothing_sent();
    Ok(())
}

#[laravel::test(app = application)]
async fn cookie_encryption_updates_tampering_and_remember_restoration(
    app: Application,
) -> laravel::Result<()> {
    let mail = mail::fake();
    let first = attempt(
        &app,
        None,
        [81, 82, 83, 84],
        "reader@example.test",
        "secret-password",
    )
    .await;
    first.assert_ok();
    let header = first
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap())
        .find(|v| v.starts_with("suspicious_login_device="))
        .unwrap();
    assert!(
        header.contains("HttpOnly")
            && header.contains("SameSite=Lax")
            && header.contains("Max-Age=31536000")
    );
    let wire = header.split(';').next().unwrap();
    assert!(!wire.contains(&first.cookie("suspicious_login_device").unwrap()));
    for cookie in [wire.to_owned(), format!("{wire}broken")] {
        app.post("/login")
            .with_ip([81, 82, 83, 84])
            .header("cookie", cookie)
            .header("user-agent", "Mozilla Chrome/142.0 Safari/537.36")
            .json(serde_json::json!({"email":"reader@example.test","password":"secret-password"}))
            .await
            .assert_ok();
    }
    let mut scores = records()
        .await?
        .iter()
        .map(|a| a.risk_score.unwrap())
        .collect::<Vec<_>>();
    scores.sort_unstable();
    assert_eq!(scores, [0, 0, 25]);
    let remembered = app.post("/login").with_ip([81,82,83,84]).header("cookie",wire).header("user-agent","Mozilla Chrome/142.0 Safari/537.36").json(serde_json::json!({"email":"reader@example.test","password":"secret-password","remember":true})).await;
    remembered.assert_ok().assert_cookie_present("remember_web");
    app.get("/me")
        .cookie("remember_web", remembered.cookie("remember_web").unwrap())
        .await
        .assert_see("reader@example.test");
    assert_eq!(records().await?.len(), 4);
    mail.assert_nothing_sent();
    Ok(())
}

#[laravel::test(app = application)]
async fn explicit_passwordless_login_is_monitored_but_direct_guard_calls_are_not(
    app: Application,
) -> laravel::Result<()> {
    let mail = mail::fake();
    let response = app.post("/admin-login").await;
    response.assert_ok();
    app.get("/me")
        .with_cookies_from(&response)
        .await
        .assert_see("reader@example.test");
    assert_eq!(records().await?.len(), 1);
    app.post("/bare-login").await.assert_ok();
    assert_eq!(records().await?.len(), 1);
    mail.assert_nothing_sent();
    Ok(())
}

#[laravel::test(app = application)]
async fn trusted_proxy_context_and_inclusive_pruning_use_native_services(
    app: Application,
) -> laravel::Result<()> {
    app.travel_to("2026-11-01T09:00:00Z".parse::<Timestamp>().unwrap());
    let mail = mail::fake();
    for (peer, forwarded) in [
        ([10, 0, 0, 2], "203.0.113.7"),
        ([198, 51, 100, 8], "203.0.113.9"),
    ] {
        app.post("/login")
            .with_ip(peer)
            .header("x-forwarded-for", forwarded)
            .header("user-agent", "Browser")
            .json(serde_json::json!({"email":"reader@example.test","password":"secret-password"}))
            .await
            .assert_ok();
    }
    let rows = records().await?;
    let ips = rows
        .iter()
        .map(|a| a.context.ip.to_string())
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(ips, ["203.0.113.7".into(), "198.51.100.8".into()].into());
    let time = rows[0].created_at;
    app.travel_to(Timestamp::from_second(time).unwrap());
    app.travel(31_535_999.seconds());
    assert_eq!(app.resolve::<SuspiciousLogin>().await.prune().await?, 0);
    app.travel(1.second());
    assert_eq!(app.resolve::<SuspiciousLogin>().await.prune().await?, 2);
    mail.assert_nothing_sent();
    Ok(())
}

fn failing_listener() -> Application {
    configured(Config {
        geolocation: Geolocation::disabled(),
        policy: Policy {
            medium_threshold: 0,
            on_medium: vec![Action::Block],
            ..Default::default()
        },
        properties: |_, _| {
            serde_json::json!({"fail_blocked_listener":true})
                .as_object()
                .unwrap()
                .clone()
        },
        ..Default::default()
    })
}

#[laravel::test(app = failing_listener)]
async fn blocked_event_failure_cannot_leave_an_authenticated_session(
    app: Application,
) -> laravel::Result<()> {
    let response = attempt(
        &app,
        None,
        [81, 82, 83, 84],
        "reader@example.test",
        "secret-password",
    )
    .await;
    response
        .assert_internal_server_error()
        .assert_reported::<std::io::Error>();
    app.get("/me")
        .with_cookies_from(&response)
        .await
        .assert_see("guest");
    assert!(records().await?[0].blocked);
    Ok(())
}

fn zero_window() -> Application {
    configured(Config {
        geolocation: Geolocation::disabled(),
        policy: Policy {
            checks: vec![
                spatie_suspicious_login::checks::Rule::FailedAttempts {
                    score: 30,
                    threshold: 1,
                    minutes: 0,
                }
                .shared(),
            ],
            ..Policy::monitor_only()
        },
        ..Default::default()
    })
}

#[laravel::test(app = zero_window)]
async fn zero_minute_window_counts_only_failures_at_the_current_second(
    app: Application,
) -> laravel::Result<()> {
    app.travel_to("2026-11-01T09:00:00Z".parse::<Timestamp>().unwrap());
    attempt(&app, None, [81, 82, 83, 84], "reader@example.test", "wrong")
        .await
        .assert_status(422);
    attempt(
        &app,
        None,
        [81, 82, 83, 84],
        "reader@example.test",
        "secret-password",
    )
    .await
    .assert_ok();
    assert_eq!(
        app.resolve::<SuspiciousLogin>()
            .await
            .attempts_for::<User>(&1)
            .await?[0]
            .risk_score,
        Some(30)
    );
    app.travel(1.second());
    attempt(
        &app,
        None,
        [81, 82, 83, 84],
        "reader@example.test",
        "secret-password",
    )
    .await
    .assert_ok();
    assert_eq!(
        app.resolve::<SuspiciousLogin>()
            .await
            .attempts_for::<User>(&1)
            .await?[1]
            .risk_score,
        Some(0)
    );
    Ok(())
}
