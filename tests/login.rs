//! Real framework session auth, events, database history and local-only mail.

#![cfg(feature = "sqlite")]

use std::sync::{Arc, Mutex};

use laravel::Application;
use laravel::auth::{Auth, Authenticatable, RememberToken};
use laravel::config::database::ConnectionConfig;
use laravel::config::mail::MailerConfig;
use laravel::container::Inject;
use laravel::db::{self, col};
use laravel::event::Event;
use laravel::hash::{Password, PasswordHash};
use laravel::http::{Request, Response};
use laravel::mail::{self, Email, MailerDefinition, Message, SentMessage, Transport};
use laravel::model::{self, create, model};
use laravel::testing::{MakesConsoleRequests, MakesHttpRequests, TestResponse};
use laravel::time::{Timestamp, ToSpan};
use serde::Deserialize;
use spatie_suspicious_login::{
    Config, DeviceCookie, LoginAttempt, LoginAttemptRecorded, LoginUser, Reason, RiskLevel,
    SuspiciousLogin, SuspiciousLoginMail, attempts_for, migrate, prune, trust,
};

#[model]
#[derive(Authenticatable)]
struct User {
    pub id: i64,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
}

impl LoginUser for User {
    fn suspicious_login_email(&self) -> Option<&str> {
        Some(&self.email)
    }
}

#[derive(Default)]
struct Recorded(Mutex<Vec<LoginAttempt>>);

#[derive(Default)]
struct Inbox(Mutex<Vec<Email>>);

struct LocalTransport {
    inbox: Arc<Inbox>,
    fail: bool,
}

impl Transport for LocalTransport {
    async fn send(&self, email: &Email) -> laravel::Result<SentMessage> {
        if self.fail {
            return Err(std::io::Error::other("local mail transport unavailable").into());
        }
        self.inbox.0.lock().unwrap().push(email.clone());
        Ok(SentMessage::new("local-message"))
    }
}

#[derive(Deserialize)]
struct Credentials {
    email: String,
    password: Password,
    #[serde(default)]
    remember: bool,
}

async fn login(
    auth: Auth<User>,
    service: Inject<SuspiciousLogin>,
    request: Request,
) -> laravel::Result<Response> {
    let credentials: Credentials = request.json()?;
    let user = service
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

async fn explicit_login(
    auth: Auth<User>,
    service: Inject<SuspiciousLogin>,
    request: Request,
) -> laravel::Result<&'static str> {
    let user = User::query().first().await?.unwrap();
    service.login(&auth, &request, &user, false).await?;
    Ok("logged in")
}

async fn me(auth: Auth<User>) -> laravel::Result<String> {
    Ok(auth.user().await?.map_or("guest".into(), |user| user.email))
}

async fn setup(config: Config) -> laravel::Result<Application> {
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_config(|config, _| {
            let mut connection = ConnectionConfig::new("sqlite::memory:");
            connection.max_connections = 1;
            config.database.default = "test".into();
            config.database.add_connection("test", connection);
            config
                .mail
                .add_mailer("security", MailerConfig::custom("local").settings(false));
            config
                .mail
                .add_mailer("unavailable", MailerConfig::custom("local").settings(true));
        })
        .with_providers(move |providers| {
            providers.add(SuspiciousLogin::new(config).unwrap());
        })
        .with_services(|services| {
            services.instance(Recorded::default());
            services.instance(Inbox::default());
            services
                .mail()
                .extend("local", |app, definition: MailerDefinition| async move {
                    Ok(LocalTransport {
                        inbox: app.resolve::<Inbox>().await?,
                        fail: *definition.settings::<bool>()?,
                    })
                });
        })
        .with_events(|events, _| {
            events.listen(
                |event: Event<LoginAttemptRecorded>, recorded: Inject<Recorded>| async move {
                    let count = db::table("suspicious_login_attempts")
                        .filter(col("id").eq(&event.0.id))
                        .count()
                        .await?;
                    assert_eq!(count, 1);
                    recorded.0.lock().unwrap().push(event.0.clone());
                    Ok::<_, laravel::Error>(())
                },
            );
        })
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
        })
        .with_schedule(|schedule, _| {
            schedule
                .call(|monitor: Inject<SuspiciousLogin>| async move {
                    monitor.prune().await?;
                    Ok::<_, laravel::Error>(())
                })
                .name("prune-login-history")
                .daily_at("09:00");
        })
        .with_middleware(|middleware, _| {
            middleware.trust_proxies(["10.0.0.0/8"]);
            middleware.web(|web| {
                web.append(DeviceCookie);
            });
        })
        .with_routing(|routing, _| {
            routing.web(|routes| {
                routes.post("/login", login);
                routes.post("/admin-login", explicit_login);
                routes.get("/me", me);
                routes.get("/bare-login", |auth: Auth<User>| async move {
                    auth.attempt("reader@example.test", &Password::from("secret-password"))
                        .await?;
                    Ok::<_, laravel::Error>("unmonitored")
                });
            });
        })
        .create();
    app.travel_to("2026-11-01T09:00:00Z".parse::<Timestamp>().unwrap());
    app.scope(async || {
        db::transaction(async |tx| migrate(tx).await).await?;
        db::default_connection()?
            .schema()
            .create("users", |table| {
                table.id();
                table.string("email").unique();
                table.string("password");
                table.remember_token();
            })
            .await?;
        create!(User {
            email: "reader@example.test",
            password: "secret-password"
        })
        .await?;
        create!(User {
            email: "other@example.test",
            password: "secret-password"
        })
        .await?;
        Ok::<_, laravel::Error>(())
    })
    .await?;
    Ok(app)
}

async fn observed(app: &Application) -> Vec<LoginAttempt> {
    app.resolve::<Recorded>().await.0.lock().unwrap().clone()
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
        .header("user-agent", "Browser/141")
        .json(serde_json::json!({ "email": email, "password": password }));
    if let Some(cookie) = cookie {
        request = request.cookie("suspicious_login_device", cookie);
    }
    request.await
}

#[tokio::test]
async fn real_logins_persist_context_and_warn_without_blocking_then_require_explicit_trust()
-> laravel::Result<()> {
    let app = setup(Config::default()).await?;
    app.scope(async || {
        let mail = mail::fake();
        let first = attempt(&app, None, [81,82,83,84], "reader@example.test", "secret-password").await;
        first.assert_ok().assert_cookie_present("suspicious_login_device");
        app.get("/me").with_cookies_from(&first).await.assert_see("reader@example.test");
        let cookie = first.cookie("suspicious_login_device").unwrap();
        let returning = app.post("/login").cookie("suspicious_login_device", &cookie)
            .with_ip([81,82,83,84]).header("user-agent", "Browser/142")
            .json(serde_json::json!({ "email": "reader@example.test", "password": "secret-password" })).await;
        returning.assert_ok();
        mail.assert_nothing_sent();
        app.travel(30.minutes());
        let unfamiliar = attempt(&app, None, [93,184,216,34], "reader@example.test", "secret-password").await;
        unfamiliar.assert_ok();
        app.get("/me").with_cookies_from(&unfamiliar).await.assert_see("reader@example.test");
        let attempts = observed(&app).await;
        assert_eq!(attempts.iter().map(|a| (a.risk_score, a.risk_level, a.trusted)).collect::<Vec<_>>(), [
            (Some(0), Some(RiskLevel::Low), true), (Some(0), Some(RiskLevel::Low), true), (Some(70), Some(RiskLevel::High), false),
        ]);
        assert_eq!(attempts[0].context.device_fingerprint, attempts[1].context.device_fingerprint);
        assert_eq!(attempts[2].reasons, [Reason::NewDevice, Reason::NewIp]);
        assert_eq!(attempts_for::<User>(&1).await?.len(), 3);
        assert!(attempts_for::<User>(&2).await?.is_empty());
        mail.assert_sent_times::<SuspiciousLoginMail>(1).assert_sent_where::<SuspiciousLoginMail>(|sent| {
            sent.has_to("reader@example.test") && sent.mailable().attempt.id == attempts[2].id
                && sent.text().unwrap().contains("93.184.216.34")
        });
        let new_cookie = unfamiliar.cookie("suspicious_login_device").unwrap();
        attempt(&app, Some(&new_cookie), [93,184,216,34], "reader@example.test", "secret-password").await.assert_ok();
        assert_eq!(observed(&app).await.last().unwrap().risk_level, Some(RiskLevel::High));
        assert!(trust(&attempts[2].id).await?);
        attempt(&app, Some(&new_cookie), [93,184,216,34], "reader@example.test", "secret-password").await.assert_ok();
        assert_eq!(observed(&app).await.last().unwrap().risk_score, Some(0));
        assert!(attempts_for::<User>(&1).await?.iter().find(|a| a.id == attempts[2].id).unwrap().trusted);
        Ok::<_, laravel::Error>(())
    }).await
}

#[tokio::test]
async fn rejected_credentials_do_not_seed_trust_and_never_store_passwords_or_send_mail()
-> laravel::Result<()> {
    let app = setup(Config::default()).await?;
    app.scope(async || {
        let mail = mail::fake();
        let failed = attempt(
            &app,
            None,
            [81, 82, 83, 84],
            "reader@example.test",
            "incorrect-password",
        )
        .await;
        failed.assert_status(422);
        app.get("/me")
            .with_cookies_from(&failed)
            .await
            .assert_see("guest");
        attempt(
            &app,
            None,
            [1, 2, 3, 4],
            "unknown@example.test",
            "another-secret",
        )
        .await
        .assert_status(422);
        let failures = observed(&app).await;
        assert!(
            failures.iter().all(|a| !a.successful
                && !a.trusted
                && a.risk_score.is_none()
                && a.user_id.is_none())
        );
        assert!(!trust(&failures[0].id).await?);
        let payloads: Vec<String> = db::table("suspicious_login_attempts")
            .select(["data"])
            .get()
            .await?;
        assert!(
            payloads.iter().all(
                |data| !data.contains("incorrect-password") && !data.contains("another-secret")
            )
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
        assert_eq!(observed(&app).await.last().unwrap().risk_score, Some(0));
        mail.assert_nothing_sent();
        Ok::<_, laravel::Error>(())
    })
    .await
}

#[tokio::test]
async fn context_uses_only_framework_trusted_forwarded_addresses() -> laravel::Result<()> {
    let app = setup(Config::default()).await?;
    app.scope(async || {
        let _mail = mail::fake();
        for (peer, forwarded) in [([10,0,0,2], "203.0.113.7"), ([198,51,100,8], "203.0.113.9"), ([10,0,0,3], "203.0.113.10, 10.0.0.2")] {
            app.post("/login").with_ip(peer).header("x-forwarded-for", forwarded)
                .json(serde_json::json!({ "email": "reader@example.test", "password": "secret-password" }))
                .await.assert_ok();
        }
        assert_eq!(observed(&app).await.iter().map(|a| a.context.ip.to_string()).collect::<Vec<_>>(), ["203.0.113.7", "198.51.100.8", "203.0.113.10"]);
    }).await;
    Ok(())
}

#[tokio::test]
async fn failure_window_and_threshold_are_inclusive_and_scoped_to_the_identifier()
-> laravel::Result<()> {
    let app = setup(Config::default()).await?;
    app.scope(async || {
        let mail = mail::fake();
        let first = attempt(
            &app,
            None,
            [81, 82, 83, 84],
            "reader@example.test",
            "secret-password",
        )
        .await;
        let cookie = first.cookie("suspicious_login_device").unwrap();
        for _ in 0..4 {
            attempt(
                &app,
                Some(&cookie),
                [81, 82, 83, 84],
                "reader@example.test",
                "wrong",
            )
            .await
            .assert_status(422);
        }
        attempt(
            &app,
            Some(&cookie),
            [81, 82, 83, 84],
            "other@example.test",
            "wrong",
        )
        .await
        .assert_status(422);
        attempt(
            &app,
            Some(&cookie),
            [81, 82, 83, 84],
            "reader@example.test",
            "secret-password",
        )
        .await
        .assert_ok();
        assert_eq!(observed(&app).await.last().unwrap().risk_score, Some(0));
        attempt(
            &app,
            Some(&cookie),
            [81, 82, 83, 84],
            "reader@example.test",
            "wrong",
        )
        .await
        .assert_status(422);
        app.travel(15.minutes());
        attempt(
            &app,
            Some(&cookie),
            [81, 82, 83, 84],
            "reader@example.test",
            "secret-password",
        )
        .await
        .assert_ok();
        assert_eq!(
            observed(&app).await.last().unwrap().reasons,
            [Reason::RecentFailures]
        );
        app.travel(1.second());
        attempt(
            &app,
            Some(&cookie),
            [81, 82, 83, 84],
            "reader@example.test",
            "secret-password",
        )
        .await
        .assert_ok();
        assert_eq!(observed(&app).await.last().unwrap().risk_score, Some(0));
        mail.assert_nothing_sent();
    })
    .await;
    Ok(())
}

#[tokio::test]
async fn warning_builder_and_monitor_only_setting_are_honored() -> laravel::Result<()> {
    fn custom(attempt: &LoginAttempt) -> laravel::Result<Message> {
        Ok(Message::new()
            .subject("Security notice")
            .text(format!("Review {}", attempt.id)))
    }
    for warnings in [true, false] {
        let app = setup(Config {
            warning_message: custom,
            warnings,
            ..Config::default()
        })
        .await?;
        app.scope(async || {
            let mail = mail::fake();
            attempt(
                &app,
                None,
                [1, 2, 3, 4],
                "reader@example.test",
                "secret-password",
            )
            .await
            .assert_ok();
            attempt(
                &app,
                None,
                [5, 6, 7, 8],
                "reader@example.test",
                "secret-password",
            )
            .await
            .assert_ok();
            assert_eq!(
                observed(&app).await.last().unwrap().risk_level,
                Some(RiskLevel::High)
            );
            if warnings {
                mail.assert_sent_where::<SuspiciousLoginMail>(|sent| {
                    sent.subject() == "Security notice"
                        && sent.text().unwrap().starts_with("Review ")
                });
            } else {
                mail.assert_nothing_sent();
            }
        })
        .await;
    }
    Ok(())
}

#[tokio::test]
async fn pruning_is_inclusive_and_prevents_expired_context_from_seeding_trust()
-> laravel::Result<()> {
    let app = setup(Config::default()).await?;
    app.scope(async || {
        let mail = mail::fake();
        attempt(
            &app,
            None,
            [1, 2, 3, 4],
            "reader@example.test",
            "secret-password",
        )
        .await
        .assert_ok();
        let created_at = observed(&app).await[0].created_at;
        assert_eq!(prune(created_at - 1).await?, 0);
        app.travel(365.days());
        app.command("schedule:run").await.assert_successful();
        assert!(attempts_for::<User>(&1).await?.is_empty());
        attempt(
            &app,
            None,
            [5, 6, 7, 8],
            "reader@example.test",
            "secret-password",
        )
        .await
        .assert_ok();
        assert_eq!(attempts_for::<User>(&1).await?[0].risk_score, Some(0));
        mail.assert_nothing_sent();
        Ok::<_, laravel::Error>(())
    })
    .await
}

#[tokio::test]
async fn explicit_admin_login_is_monitored_but_bare_guard_calls_are_not() -> laravel::Result<()> {
    let app = setup(Config::default()).await?;
    let admin = app.post("/admin-login").await;
    admin.assert_ok();
    app.get("/me")
        .with_cookies_from(&admin)
        .await
        .assert_see("reader@example.test");
    assert_eq!(observed(&app).await.len(), 1);
    app.get("/bare-login").await.assert_ok();
    assert_eq!(observed(&app).await.len(), 1);
    Ok(())
}

#[tokio::test]
async fn disabled_monitor_leaves_no_history() -> laravel::Result<()> {
    let app = setup(Config {
        enabled: false,
        ..Config::default()
    })
    .await?;
    app.scope(async || {
        let mail = mail::fake();
        attempt(
            &app,
            None,
            [1, 2, 3, 4],
            "reader@example.test",
            "secret-password",
        )
        .await
        .assert_ok();
        assert_eq!(db::table("suspicious_login_attempts").count().await?, 0);
        mail.assert_nothing_sent();
        Ok::<_, laravel::Error>(())
    })
    .await
}

#[tokio::test]
async fn encrypted_wire_cookie_survives_browser_updates_but_tampering_creates_new_context()
-> laravel::Result<()> {
    let app = setup(Config::default()).await?;
    app.scope(async || {
        let mail = mail::fake();
        let first = attempt(&app, None, [1, 2, 3, 4], "reader@example.test", "secret-password").await;
        first.assert_ok();
        let header = first.headers().get_all("set-cookie").iter()
            .map(|value| value.to_str().unwrap())
            .find(|value| value.starts_with("suspicious_login_device=")).unwrap();
        assert!(header.contains("HttpOnly") && header.contains("SameSite=Lax"));
        let wire_cookie = header.split(';').next().unwrap();
        assert!(!wire_cookie.contains(&first.cookie("suspicious_login_device").unwrap()));
        for value in [wire_cookie.to_owned(), format!("{wire_cookie}broken")] {
            app.post("/login").with_ip([1,2,3,4]).header("cookie", value)
                .header("user-agent", "Browser/142")
                .json(serde_json::json!({"email": "reader@example.test", "password": "secret-password"}))
                .await.assert_ok();
        }
        let records = observed(&app).await;
        assert_eq!(records.iter().map(|a| a.risk_score).collect::<Vec<_>>(), [Some(0), Some(0), Some(40)]);
        assert_eq!(records[2].risk_level, Some(RiskLevel::Medium));
        mail.assert_sent_times::<SuspiciousLoginMail>(1);
    }).await;
    Ok(())
}

#[tokio::test]
async fn named_local_transport_delivers_and_delivery_errors_leave_history_and_session_intact()
-> laravel::Result<()> {
    for (mailer, should_fail) in [("security", false), ("unavailable", true)] {
        let app = setup(Config {
            mailer: Some(mailer.into()),
            ..Config::default()
        })
        .await?;
        attempt(
            &app,
            None,
            [1, 2, 3, 4],
            "reader@example.test",
            "secret-password",
        )
        .await
        .assert_ok();
        let response = attempt(
            &app,
            None,
            [5, 6, 7, 8],
            "reader@example.test",
            "secret-password",
        )
        .await;
        if should_fail {
            response
                .assert_internal_server_error()
                .assert_reported::<std::io::Error>();
            assert!(app.resolve::<Inbox>().await.0.lock().unwrap().is_empty());
        } else {
            response.assert_ok();
            let inbox = app.resolve::<Inbox>().await;
            let delivered = inbox.0.lock().unwrap();
            assert_eq!(delivered.len(), 1);
            assert_eq!(delivered[0].to()[0].email(), "reader@example.test");
            assert_eq!(delivered[0].subject(), "Unusual login to your account");
        }
        app.get("/me")
            .with_cookies_from(&response)
            .await
            .assert_see("reader@example.test");
        app.scope(async || {
            let rows = attempts_for::<User>(&1).await?;
            assert_eq!(rows.len(), 2);
            assert!(
                rows.iter()
                    .any(|row| row.risk_level == Some(RiskLevel::High))
            );
            Ok::<_, laravel::Error>(())
        })
        .await?;
    }
    Ok(())
}

#[tokio::test]
async fn remember_restoration_does_not_create_another_attempt_and_storage_errors_are_not_bad_passwords()
-> laravel::Result<()> {
    let app = setup(Config::default()).await?;
    let response = app
        .post("/login")
        .json(serde_json::json!({
            "email": "reader@example.test", "password": "secret-password", "remember": true
        }))
        .await;
    response.assert_ok().assert_cookie_present("remember_web");
    app.get("/me")
        .cookie("remember_web", response.cookie("remember_web").unwrap())
        .await
        .assert_see("reader@example.test");
    assert_eq!(observed(&app).await.len(), 1);
    app.scope(async || {
        db::default_connection()?.schema().drop("users").await?;
        Ok::<_, laravel::Error>(())
    })
    .await?;
    attempt(
        &app,
        None,
        [1, 2, 3, 4],
        "reader@example.test",
        "secret-password",
    )
    .await
    .assert_internal_server_error();
    assert_eq!(observed(&app).await.len(), 1);
    Ok(())
}

#[test]
fn configuration_rejects_invalid_thresholds_and_retention() {
    for (medium, high) in [(0, 70), (40, 40), (71, 70)] {
        assert!(
            SuspiciousLogin::new(Config {
                medium_threshold: medium,
                high_threshold: high,
                ..Config::default()
            })
            .is_err()
        );
    }
    assert!(
        SuspiciousLogin::new(Config {
            retention: std::time::Duration::ZERO,
            ..Config::default()
        })
        .is_err()
    );
}
