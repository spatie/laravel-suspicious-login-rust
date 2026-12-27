//! Native extension types and queue selection.
#![cfg(feature = "sqlite")]

mod support;

use laravel::{
    Application,
    auth::Auth,
    container::Inject,
    db::{self, Builder},
    hash::Password,
    http::{Request, client},
    mail::{self, Mailable, Message},
    model::{Changes, Hooks, model},
    testing::MakesHttpRequests,
    time::ToSpan,
};
use spatie_suspicious_login::{
    AttemptModel, AttemptRecord, Config, LoginAttempt, SuspiciousLogin, UserAgentFingerprinter,
    WarningMail,
    drivers::{Geolocation, LocationDriver},
    migrate_table,
    policy::Policy,
    service_provider_with,
};
use support::User;

#[model(table = "security_attempts", connection = "security", hooks)]
struct SecurityAttempt {
    pub id: String,
    pub user_type: String,
    pub user_id: Option<String>,
    pub identifier: Option<String>,
    pub successful: bool,
    pub blocked: bool,
    pub observed_at: i64,
    pub data: String,
}

impl Hooks for SecurityAttempt {
    #[expect(
        clippy::unused_async_trait_impl,
        reason = "keep the native async model-hook signature"
    )]
    async fn updating(&mut self, _: &Changes<Self>) -> laravel::Result<()> {
        let mut attempt: LoginAttempt = serde_json::from_str(&self.data)?;
        attempt
            .properties
            .insert("model_hook".into(), serde_json::json!("updated"));
        self.data = serde_json::to_string(&attempt)?;
        Ok(())
    }
}

impl AttemptModel for SecurityAttempt {
    async fn insert_attempt(attempt: &LoginAttempt) -> laravel::Result<Self> {
        Self::create()
            .id(&attempt.id)
            .user_type(&attempt.user_type)
            .user_id(attempt.user_id.clone())
            .identifier(attempt.identifier.clone())
            .successful(attempt.successful)
            .blocked(attempt.blocked)
            .observed_at(attempt.created_at)
            .data(serde_json::to_string(attempt)?)
            .await
    }
    async fn mark_blocked(&mut self) -> laravel::Result<()> {
        self.update().blocked(true).await?;
        Ok(())
    }
    fn attempts_query() -> Builder<Self> {
        Self::query()
    }
    fn attempt(&self) -> laravel::Result<LoginAttempt> {
        let mut attempt: LoginAttempt = serde_json::from_str(&self.data)?;
        attempt.blocked = self.blocked;
        Ok(attempt)
    }
}

#[derive(Debug)]
struct SecurityMail(LoginAttempt);
impl WarningMail for SecurityMail {
    fn for_attempt(attempt: LoginAttempt) -> Self {
        Self(attempt)
    }
    fn queue_connection(&self) -> Option<&str> {
        Some("security")
    }
    fn queue(&self) -> Option<&str> {
        Some("custom-security")
    }
}
impl Mailable for SecurityMail {
    fn build(&self) -> laravel::Result<Message> {
        Ok(Message::new()
            .subject("Review login")
            .text(format!("Review {}", self.0.id)))
    }
}

type Monitor = SuspiciousLogin<SecurityAttempt, UserAgentFingerprinter, SecurityMail>;

fn application() -> Application {
    support::builder()
        .with_providers(|providers| {
            providers.add(service_provider_with::<
                SecurityAttempt,
                UserAgentFingerprinter,
                SecurityMail,
            >(UserAgentFingerprinter));
        })
        .with_config(|config, _| {
            config.set(Config {
                geolocation: Geolocation {
                    driver: LocationDriver::Cloudflare,
                    ..Default::default()
                },
                queue_connection: Some("sync".into()),
                queue: Some("package-default".into()),
                properties: |request, _| {
                    serde_json::json!({"block": request.header("x-block") == Some("true")})
                        .as_object()
                        .unwrap()
                        .clone()
                },
                policy_resolver: Some(|attempt| {
                    if attempt.property("block") == Some(&serde_json::json!(true)) {
                        Policy {
                            medium_threshold: 0,
                            on_medium: vec![spatie_suspicious_login::policy::Action::Block],
                            ..Default::default()
                        }
                    } else {
                        Policy::default()
                    }
                }),
                ..Default::default()
            });
        })
        .booted(|_| async {
            db::connection("security")?
                .transaction(async |tx| migrate_table(tx, "security_attempts").await)
                .await?;
            Ok(())
        })
        .with_routing(|routing, _| {
            routing.web(|routes| {
                routes.post(
                    "/login",
                    |auth: Auth<User>, monitor: Inject<Monitor>, request: Request| async move {
                        monitor
                            .attempt(
                                &auth,
                                &request,
                                "reader@example.test",
                                &Password::from(
                                    request.header("x-password").unwrap_or("secret-password"),
                                ),
                                false,
                            )
                            .await?;
                        Ok::<_, laravel::Error>("logged in")
                    },
                );
            });
        })
        .create()
}

#[laravel::test(app = application)]
async fn selected_native_model_fingerprinter_and_mailable_drive_the_whole_flow(
    app: Application,
) -> laravel::Result<()> {
    let http = client::fake().prevent_stray_requests();
    let mail = mail::fake();
    for (agent, ip, country) in [
        ("Chrome/141.0 Safari/537.36", [81, 82, 83, 84], "be"),
        ("Chrome/142.0 Safari/537.36", [81, 82, 83, 84], "XX"),
        ("Firefox/141.0", [5, 6, 7, 8], "US"),
    ] {
        app.post("/login")
            .with_ip(ip)
            .header("user-agent", agent)
            .header("CF-IPCountry", country)
            .header("CF-IPCity", "Antwerp")
            .await
            .assert_ok();
        app.travel(1.seconds());
    }
    let monitor = app.resolve::<Monitor>().await;
    let attempts = monitor.attempts_for::<User>(&1).await?;
    assert_eq!(
        attempts.iter().map(|a| a.risk_score).collect::<Vec<_>>(),
        [Some(0), Some(0), Some(65)]
    );
    for attempt in &attempts[..2] {
        assert_eq!(
            attempt.context.device_fingerprint,
            "9c07ed1c5206bd04eb8468c8441a7ac4daa8a1d473be69320c5e7d1f361783e8"
        );
    }
    assert_eq!(attempts[0].location.as_ref().unwrap().country, "BE");
    assert!(
        attempts[1].location.is_none(),
        "request-specific Cloudflare headers are not cached"
    );
    assert_eq!(AttemptRecord::query().count().await?, 0);
    mail.assert_queued_where::<SecurityMail>(|q| {
        q.connection() == "security"
            && q.queue() == "custom-security"
            && q.subject() == "Review login"
            && q.text().is_some_and(|text| text.contains(&attempts[2].id))
    });
    app.travel(365.days());
    assert_eq!(monitor.prune().await?, 3);
    assert_eq!(SecurityAttempt::query().count().await?, 0);
    http.assert_nothing_sent();
    Ok(())
}

#[laravel::test(app = application)]
async fn absent_user_agent_preserves_the_empty_sha256_fingerprint(
    app: Application,
) -> laravel::Result<()> {
    let http = client::fake().prevent_stray_requests();
    let mail = mail::fake();
    app.post("/login").await.assert_ok();
    let attempts = app
        .resolve::<Monitor>()
        .await
        .attempts_for::<User>(&1)
        .await?;
    assert_eq!(attempts.len(), 1);
    assert_eq!(
        attempts[0].context.device_fingerprint,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    http.assert_nothing_sent();
    mail.assert_nothing_sent();
    Ok(())
}

#[laravel::test(app = application)]
async fn package_queue_settings_apply_to_default_mailable(app: Application) -> laravel::Result<()> {
    let mail = mail::fake();
    let user = User::find(1).await?.unwrap();
    let attempt = LoginAttempt::new(
        Some(&user),
        true,
        spatie_suspicious_login::LoginContext {
            ip: "81.82.83.84".parse().unwrap(),
            user_agent: Some("Browser".into()),
            device_fingerprint: "test".into(),
        },
    )?;
    let monitor = SuspiciousLogin::<AttemptRecord, UserAgentFingerprinter>::new(
        Config {
            geolocation: Geolocation::disabled(),
            queue_connection: Some("security".into()),
            queue: Some("security-warnings".into()),
            policy: Policy::monitor_only(),
            ..Default::default()
        },
        UserAgentFingerprinter,
    )?;
    monitor.notify(&attempt, "reader@example.test").await?;
    mail.assert_queued_where::<spatie_suspicious_login::SuspiciousLoginMail>(|q| {
        q.connection() == "security"
            && q.queue() == "security-warnings"
            && q.text().is_some_and(|text| text.contains("81.82.83.84"))
    });
    let _ = app;
    Ok(())
}

#[laravel::test(app = application)]
async fn custom_model_failure_queries_and_block_updates_use_its_connection(
    app: Application,
) -> laravel::Result<()> {
    let http = client::fake().prevent_stray_requests();
    let mail = mail::fake();
    for _ in 0..5 {
        app.post("/login")
            .with_ip([81, 82, 83, 84])
            .header("user-agent", "Browser")
            .header("x-password", "wrong")
            .header("accept", "application/json")
            .await
            .assert_status(422);
    }
    app.travel(1.minutes());
    let response = app
        .post("/login")
        .with_ip([81, 82, 83, 84])
        .header("user-agent", "Browser")
        .header("x-block", "true")
        .header("accept", "application/json")
        .await;
    response.assert_status(422);
    app.get("/me")
        .with_cookies_from(&response)
        .await
        .assert_see("guest");
    let rows = app
        .resolve::<Monitor>()
        .await
        .attempts_for::<User>(&1)
        .await?;
    assert_eq!(rows.len(), 1);
    assert!(rows[0].blocked);
    assert_eq!(
        rows[0].property("model_hook"),
        Some(&serde_json::json!("updated"))
    );
    assert_eq!(rows[0].risk_score, Some(30));
    assert_eq!(rows[0].reasons[0].check, "FailedAttempts");
    assert_eq!(SecurityAttempt::query().count().await?, 6);
    assert_eq!(AttemptRecord::query().count().await?, 0);
    mail.assert_nothing_sent();
    http.assert_nothing_sent();
    Ok(())
}
