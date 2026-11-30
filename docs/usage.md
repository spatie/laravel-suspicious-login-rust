---
title: Usage
weight: 4
---

## Monitor authentication

Implement `LoginUser::suspicious_login_email` on your `Authenticatable` user. Return an application-approved warning destination, or `None` to skip mail for that user. This package never looks up an external account.

In a login handler, pass validated credentials to the service injected by its provider:

```rust
use laravel::{auth::Auth, container::Inject, hash::Password, http::Request};
use spatie_suspicious_login::{LoginUser, SuspiciousLogin};

async fn authenticate<U: LoginUser>(
    monitor: Inject<SuspiciousLogin>,
    auth: Auth<U>,
    request: Request,
    identifier: &str,
    password: &Password,
) -> laravel::Result<U> {
    monitor.attempt(&auth, &request, identifier, password, false).await
}
```

The last argument enables remember-me when true. This calls the framework's session guard, including credential validation and session rotation. A rejected password keeps the framework's validation response. Stored failures have an identifier but no user ID because the guard does not expose which account failed. Passwords are never stored in history or event payloads. Validate and bound login identifiers in the application, and keep rate limiting on login routes.

For an already verified social-login identity, use `monitor.login(&auth, &request, &user, remember).await?`. This still calls the real session guard. Never pass an identity based only on untrusted form input. Community and admin handlers must both call monitored methods if both need history.

The package dispatches a private observation event, handles it with the provider's framework listener, persists the attempt, then dispatches `LoginAttemptRecorded`. Applications can listen for `Event<LoginAttemptRecorded>` to extend auditing. Warnings follow that event. Register the provider once, not both as a provider and as another event listener.

Direct guard calls, request/API guards, and session/remember restoration produce no new attempt. There is no automatic auth-event observer in framework 0.1.0. The integration tests include a direct guard call to make that boundary explicit.

## Risk and trust

Default scores are 40 for a new browser cookie, 30 for a new client IP, and 30 for at least five rejected credentials for the same identifier in the preceding 15 minutes. Both time boundaries are inclusive. There must be trusted history before unfamiliar-context checks run. Scores below 40 are low, 40 through 69 medium, and 70 or more high.

Low-risk successes become trusted. Medium/high successes remain untrusted even though authentication is not blocked. `trust(attempt_id).await?` approves a successful attempt after your own verification and authorization. It cannot approve failed credentials. It is not a public verification endpoint or a signed approval-link implementation. A first login can still include a recent-failures score.

`attempts_for::<User>(&user_id).await?` reads successful history for that user. Failed attempts are stored in the same table and exposed through `LoginAttemptRecorded`, but cannot be attributed to a user ID through the framework guard. Timestamp ties are ordered by attempt ID, not insertion order. Pruning removes context used by future assessments.

## Configure warnings

```rust
use spatie_suspicious_login::{Config, LoginAttempt, SuspiciousLogin};
use laravel::mail::Message;

fn warning(attempt: &LoginAttempt) -> laravel::Result<Message> {
    Ok(Message::new()
        .subject("Please review your recent login")
        .text(format!("Review login {} from {}", attempt.id, attempt.context.ip)))
}

let monitor = SuspiciousLogin::new(Config {
    warning_message: warning,
    medium_threshold: 40,
    high_threshold: 70,
    ..Config::default()
})?;
# let _ = monitor;
# Ok::<(), spatie_suspicious_login::Error>(())
```

Register that instance as the provider. Set `mailer` to a named framework mailer, `warnings = false` for record-only monitoring, or `enabled = false` to bypass recording and warnings. A custom builder may return a framework view-backed message. Escape untrusted browser/identifier data if you render HTML. The default warning is plain text.

Warnings are sent synchronously through `mail::to(...).send(...)`. A mail or database failure propagates; it does not undo an established session. The attempt is stored before warning delivery, and a mail failure leaves it stored. There is no durable outbox, automatic retry or exactly-once delivery guarantee. Do not retry the whole login after a delivery error. Extend the recorded event with an application outbox if durable delivery is required.

## Daily cleanup

Retention defaults to 365 days. Register a daily task with the real scheduler:

```rust
use laravel::container::Inject;
use spatie_suspicious_login::SuspiciousLogin;

laravel::Application::configure().with_schedule(|schedule, _| {
    schedule.call(|monitor: Inject<SuspiciousLogin>| async move {
        let removed = monitor.prune().await?;
        println!("Pruned {removed} login attempts");
        Ok::<_, laravel::Error>(())
    }).name("suspicious-login:prune").daily();
});
```

The application must run `schedule:run` through its normal scheduler process. Registering a callback does not start a scheduler. `prune(cutoff_unix_seconds)` supports explicit inclusive cutoffs for maintenance. Both operations delete only login history, not users or sessions.

## Limits

Cookie possession is only a familiarity signal. A stolen cookie or compromised first login can affect the baseline. IP changes are common on mobile networks and VPNs. Simultaneous first logins can both establish baselines; monitoring is not a serialized fraud decision or authentication barrier. The package does not block, locate users, detect impossible travel, query reputation providers, or promise that a low score is safe.
